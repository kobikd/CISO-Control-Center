# Domain Recon & Vendor CRUD — Design

**Date:** 2026-04-25
**Scope:** Builds on the Risk Knowledge Graph pillar (merged 2026-04-25). Adds three threads of functionality on top of the existing vendor + asset infrastructure. Single-pillar scope — one spec, one implementation plan.

---

## 1. Overview

Today CCC has GET/PATCH on vendors and full CRUD on assets, but no UI for either, and the existing `POST /assets/{id}/scan` route doesn't actually enqueue any work. Vendors only enter the system through the YAML seed and the unmapped-library drawer flow. There is no way for a CISO to:

- Add a vendor manually (e.g. they signed a new SaaS contract).
- Remove a vendor (duplicate, decommissioned).
- Add an external-facing domain and discover what third-party services it loads.

This spec covers three coordinated threads that together close that gap:

1. **Vendor add/delete** — admin-only `POST /vendors` and `DELETE /vendors/{id}` with a `force` flag to handle the "vendor has libraries / detections pointing at it" case.
2. **Domain inventory UI** — flesh out the `Assets.tsx` stub into a real list with add / delete / scan-now actions, and surface scan-job status inline.
3. **Web reconnaissance scanner** — a new Celery task that fetches the live URL, inspects HTTP / TLS / HTML / cookie signals, matches against a curated fingerprint catalog, and persists detections into a new `vendor_detections` table. Auto-creates `tier_3` vendors for fingerprints whose slug doesn't exist yet. Runs on add, on demand, and weekly.

Bug fix bundled in: `POST /assets/{id}/scan` currently creates a `ScanJob` row but never calls Celery. We wire it to the dispatcher as part of this work.

### 1.1 Locked decisions

- Web recon, **not** SCA-on-domains. Syft doesn't fit the "what SaaS does my customer-facing app load" mental model — runtime detection (headers, TLS, JS, cookies) does.
- **Hand-curated `web_fingerprints.yaml`** (~30 entries to start), not Wappalyzer's open data. CISOs care about decision-relevant vendors (payment, identity, analytics, infra), not "this site uses jQuery." We can add a Wappalyzer importer later if curation feels limiting.
- **Auto-scan on add + weekly beat refresh + manual rescan button.** Vendor inventory is only useful if it's current; weekly is cheap (one HTTP GET + TLS handshake per domain).
- **Vendor delete is block-by-default with `?force=true` escape hatch.** Hard cascade is dangerous, never-allowed is annoying for accidental duplicates. Force surfaces a confirm dialog showing blast radius.
- Detections live in a **new `vendor_detections` table**, not stretched onto `libraries`. A library is a code-side dependency with version + ecosystem + license; a runtime detection isn't.

---

## 2. Data Model

One new table. No changes to `vendors` or `assets`.

### 2.1 `vendor_detections`

| Column | Type | Notes |
|---|---|---|
| `id` | BigInt PK | |
| `asset_id` | FK → `assets.id` ON DELETE CASCADE | Detections die with their asset. |
| `vendor_id` | FK → `vendors.id` ON DELETE CASCADE | A detection without a vendor is meaningless — cascade. |
| `signal_type` | Enum(`header`, `tls_issuer`, `script_src`, `cookie`, `link_href`) | Which fingerprint tier matched. |
| `signal_value` | String(512) | Raw value that matched (e.g. `cf-ray: 8a1f3c…`, `Cloudflare, Inc.`, `https://js.stripe.com/v3`). Kept for explainability/audit; surfaced in the asset detail drawer. |
| `first_seen_at` | TIMESTAMP, NOT NULL | Set on first match. |
| `last_seen_at` | TIMESTAMP, NOT NULL | Updated on every successful re-scan. |

**Constraints:**
- `UNIQUE (asset_id, vendor_id, signal_type, signal_value)` — re-runs upsert into `last_seen_at` instead of inserting duplicates.
- Index on `asset_id`, index on `vendor_id`.

**Enum:**

```python
class DetectionSignalType(str, enum.Enum):
    header = "header"
    tls_issuer = "tls_issuer"
    script_src = "script_src"
    cookie = "cookie"
    link_href = "link_href"
```

### 2.2 FK behavior summary (after this work)

- `libraries.vendor_id` → ON DELETE SET NULL (existing — library data is precious, mapping is recoverable).
- `vendor_detections.vendor_id` → ON DELETE CASCADE (new — orphan detections are noise).
- `vendor_detections.asset_id` → ON DELETE CASCADE (new — detections belong to the asset).

Vendor delete with `force=true` therefore: nullifies library FKs, cascade-deletes detections via the FK, removes the vendor row. One transaction.

### 2.3 Migration

One Alembic revision: creates `vendor_detections` plus the `DetectionSignalType` ENUM. Adds `web_recon` to the existing `ScanJobType` ENUM (see §4.2).

---

## 3. Web Reconnaissance Scanner

New module: `app/scanning/web_recon.py`. Independent of `sbom_tool.py`; no shared state.

### 3.1 Fingerprint catalog

`app/scanning/web_fingerprints.yaml` — same DB-as-source-of-truth philosophy as `vendor_map.yaml`. Loaded at scanner-module import time, compiled into a list of `(VendorSlug, list[CompiledSignal])` tuples for hot-path performance.

```yaml
- vendor_slug: cloudflare
  vendor_name: Cloudflare
  criticality: tier_1
  signals:
    - { type: header,     name: server, pattern: '^cloudflare' }
    - { type: header,     name: cf-ray, pattern: '.+' }
    - { type: tls_issuer,               pattern: 'Cloudflare,?\s*Inc' }

- vendor_slug: stripe
  vendor_name: Stripe
  criticality: tier_1
  signals:
    - { type: script_src, pattern: 'https://js\.stripe\.com/' }
    - { type: cookie,     pattern: '^__stripe_' }

- vendor_slug: segment
  vendor_name: Segment
  criticality: tier_2
  signals:
    - { type: script_src, pattern: 'cdn\.segment\.com' }
```

YAML schema:
- `vendor_slug` (required): kebab-case, matches the `vendors.slug` column rules.
- `vendor_name` (required): human-readable name used for auto-creation.
- `criticality` (optional, default `tier_3`): used only when the scanner auto-creates the vendor row.
- `signals[]` (required, ≥1): each entry has `type` (one of the `DetectionSignalType` enum values), `pattern` (a Python regex compiled at load time), and optionally `name` (only for `type: header` — the header name to inspect; case-insensitive).

Initial catalog targets ~30 vendors across CDN/edge, payments, identity/auth, analytics, observability, marketing, and developer infra. Growing the file is a one-line PR.

### 3.2 Scan flow

`run_web_recon(asset_id)` → `run_web_recon_async(db, http, asset_id)`:

1. Load asset. If `asset.type != AssetType.domain`, mark the `ScanJob` as `done` with `error_message="skipped: non-domain asset"` (or add a `skipped` status — see §4.2 note) and return. Don't fail the worker.
2. Insert a `ScanJob(asset_id, type=web_recon, status=running, started_at=now)`. Commit so the row is visible to polling clients.
3. **Fetch.** `httpx.AsyncClient(follow_redirects=True, timeout=10.0, headers={"User-Agent": "CCC-Recon/0.1"})` → `GET asset.url`. Capture: response headers, body bytes, final URL, response cookies (`Set-Cookie` names).
4. **TLS observation (HTTPS only).** Side-channel handshake using the standard library, wrapped in `asyncio.to_thread` so the blocking socket calls don't stall the event loop:
   ```python
   def _fetch_tls_issuer(host: str) -> str | None:
       ctx = ssl.create_default_context()
       with socket.create_connection((host, 443), timeout=5) as sock:
           with ctx.wrap_socket(sock, server_hostname=host) as ssock:
               cert = ssock.getpeercert()
       return _extract_cn(cert["issuer"])

   issuer_cn = await asyncio.to_thread(_fetch_tls_issuer, host)
   ```
   `httpx.Response` doesn't expose the cert chain stably across versions — doing this side-channel keeps the TLS tier independent of httpx internals. **HTTP-only URLs skip this step** without failing the scan. TLS errors (handshake failure, certificate verification failure, connection refused on 443) are caught and logged; the scan continues using only the HTTP/HTML/cookie tiers.
5. **Parse HTML.** `BeautifulSoup(body, "lxml", parse_only=SoupStrainer(["script", "link"]))`. The `SoupStrainer` skips Tag-node construction for everything except `<script>` and `<link>` — the difference between bs4 being usable and being a 200ms tax on JS-heavy SPAs. Extract `[s.get("src") for s in soup.find_all("script") if s.get("src")]` and the `<link href>` analog.
6. **Build observation bag.** A `RawObservation` dataclass with five lists: `headers: list[tuple[str, str]]`, `tls_issuer: str | None`, `script_srcs: list[str]`, `link_hrefs: list[str]`, `cookie_names: list[str]`.
7. **Match.** For each fingerprint entry, run each signal against its observation slice. First match per `(vendor_slug, signal_type)` wins; collect a flat list of `Detection(vendor_slug, signal_type, signal_value)` tuples.
8. **Vendor resolution.** For each unique `vendor_slug` in detections, look it up in `vendors`. If absent, INSERT `Vendor(slug=..., name=fp.vendor_name, criticality=fp.criticality, breach_status=none)` and append a marker to `breach_notes`: `"auto-created by web recon on YYYY-MM-DD"`. (We reuse `breach_notes` rather than adding a new column — the rule is small enough that extending the model would be over-design. A future enhancement could add a dedicated `auto_created` boolean.)
9. **Upsert detections.** For each detection, `INSERT ... ON DUPLICATE KEY UPDATE last_seen_at = NOW()` keyed on the unique constraint. New rows set both `first_seen_at` and `last_seen_at`.
10. **Finalize.** `ScanJob.status = done`, set `completed_at`. Commit.
11. **Error path.** On any exception (DNS failure, TLS handshake error, timeout, 5xx body that fails to parse, MySQL error): set `ScanJob.status = failed` with `error_message=str(e)`, commit, re-raise. Same shape as `run_sca_scan`.

### 3.3 Auto-created vendors — visibility

Auto-created vendors are visible in the table immediately, with their YAML-defined tier. No review queue. The marker in `breach_notes` lets an admin spot them at a glance and edit if needed. A "review pending" workflow would be friction without catching real problems — skipped for v1.

### 3.4 What recon does NOT do (out of scope)

- No JS execution. We don't render the page; we parse static HTML. Some vendor signals only appear in dynamically-injected scripts and we will miss those.
- No deep crawl. One GET per asset, no link-following beyond redirects.
- No HTTP authentication, captcha solving, or SSO flow handling.
- No IP range / CIDR scanning. Only `AssetType.domain` is in scope.
- No Redis caching layer. Each scan IS the network call (unlike SCA, where KEV/EOL caches keep the worker offline). Bounded by the 10s timeout.

---

## 4. API Surface

### 4.1 Vendor endpoints (additions)

```
POST   /api/v1/vendors                    — admin only
DELETE /api/v1/vendors/{id}?force=false   — admin only
```

`POST /vendors` body:

```json
{ "name": "Stripe", "slug": "stripe", "website": "https://stripe.com", "criticality": "tier_1" }
```

- `name` (required), `slug` (required, must match `^[a-z0-9]+(?:-[a-z0-9]+)*$`), `website` (optional URL), `criticality` (optional, default `tier_3`).
- Slug or name uniqueness violation → 409 with the offending field in the error body.
- Slug regex violation → 422.
- Returns `VendorOut`.

`DELETE /vendors/{id}`:

- Compute `libraries_count = COUNT(libraries WHERE vendor_id = id)` and `detections_count = COUNT(vendor_detections WHERE vendor_id = id)`.
- If both are zero → delete, return 204.
- If either is non-zero and `force` is false/absent → return **409**:
  ```json
  { "detail": "vendor has references", "blast_radius": { "libraries": 12, "detections": 3 } }
  ```
- If `force=true` → in one transaction: `UPDATE libraries SET vendor_id = NULL WHERE vendor_id = id`, then `DELETE FROM vendors WHERE id = id` (detections cascade-delete via FK). Return 204.

Both routes require admin role (uses existing `require_admin` dependency).

### 4.2 Scan trigger fix

`POST /api/v1/assets/{id}/scan` — currently broken (creates a `ScanJob` row, never enqueues Celery). Fix:

- Accept optional `?type=web_recon|sca|vuln_scan` query param. Default: `web_recon` for `AssetType.domain`, otherwise 400 ("no scan type defined for non-domain assets in this work" — `sca` is left as the existing daily-beat path; this work doesn't add a manual SCA trigger, but the param is wired for future pillars).
- Add `web_recon` to the `ScanJobType` enum. One-line model change + Alembic ENUM addition.
- After inserting the `ScanJob` row, enqueue the matching task via the dispatcher (§5.2), passing the new `scan_job.id` so the worker can update the row.
- Response shape unchanged: `{"scan_job_id": <int>, "status": "pending"}`. Frontend doesn't break.

**Note on `ScanJobStatus`:** the existing enum is `pending | running | done | failed`. Keep that — the "skipped" case (non-domain asset hit by web recon) is recorded as `done` with `error_message="skipped: ..."` rather than adding a fifth status. Less invasive; the message is the audit trail.

### 4.3 Asset detail data

New endpoint to feed the asset detail drawer (§6.3):

```
GET /api/v1/assets/{id}/detections     — any logged-in user
```

Returns:

```json
[
  {
    "vendor": { "id": 7, "slug": "cloudflare", "name": "Cloudflare", "criticality": "tier_1", "breach_status": "none", ... },
    "signals": [
      { "type": "header",     "value": "cf-ray: 8a1f3c...", "first_seen_at": "...", "last_seen_at": "..." },
      { "type": "tls_issuer", "value": "Cloudflare, Inc.",   "first_seen_at": "...", "last_seen_at": "..." }
    ]
  },
  ...
]
```

Implementation: SELECT detections JOIN vendors WHERE asset_id = :id, group in Python (dataset is small per-asset). The existing `GET /assets/{id}/scan-jobs` already returns scan history — drawer reuses it.

### 4.4 Asset create side-effect

`POST /api/v1/assets` — already exists. Add: when `type=domain`, after the commit, dispatch `run_web_recon` for the new asset (§5.2). Same path as the manual scan-now button.

---

## 5. Celery Wiring

### 5.1 New worker module

`workers/web_recon.py` — mirrors the `workers/scans.py` pattern. Sync Celery task delegates to an async implementation.

```python
@celery_app.task(bind=True, name="workers.web_recon.run_web_recon")
def run_web_recon(self, asset_id: int, scan_job_id: int | None = None): ...

async def run_web_recon_async(db, http, asset_id, scan_job_id): ...

@celery_app.task(name="workers.web_recon.refresh_all_domains")
def refresh_all_domains(): ...
```

`scan_job_id` is optional so the same task can be called both from the API (with a pre-created job row) and from the beat refresh (which creates the job row itself, atomically with the dispatch). Both code paths go through `run_web_recon_async`, which is the only place that touches `ScanJob.status`.

### 5.2 Scan dispatcher

`app/services/scan_dispatch.py` — thin wrapper so route handlers don't import Celery directly (keeps routes unit-testable without a broker).

```python
def dispatch_scan(scan_job: ScanJob, asset: Asset) -> None:
    if scan_job.type == ScanJobType.web_recon:
        from workers.web_recon import run_web_recon
        run_web_recon.delay(asset.id, scan_job.id)
    elif scan_job.type == ScanJobType.sca:
        from workers.scans import run_sca_scan
        run_sca_scan.delay(asset.id)
    else:
        raise ValueError(f"no dispatcher for {scan_job.type}")
```

`POST /assets/{id}/scan` and `POST /assets` (the auto-trigger) both go through this.

### 5.3 Queue routing

Add `recon` queue. Compose worker command becomes:

```
celery -A workers.celery_app worker -Q scans,intel,recon -l info
```

Update `celery_app.task_routes` to route `workers.web_recon.*` to `recon`.

### 5.4 Beat schedule

One new entry in `celery_app.beat_schedule`:

```python
"refresh-web-recon-weekly": {
    "task": "workers.web_recon.refresh_all_domains",
    "schedule": crontab(minute=0, hour=3, day_of_week=1),  # Monday 03:00 UTC
},
```

`refresh_all_domains` enumerates `Asset` rows where `type=domain AND deleted_at IS NULL` and `.delay()`s `run_web_recon` for each (creating the `ScanJob` row inside the per-asset task to avoid a long DB transaction in the dispatcher).

---

## 6. Frontend

### 6.1 Vendor add/delete UI (`pages/Vendors.tsx`)

- New header button: **"+ Add Vendor"** — admin-only (`useAuth().user.role === "admin"`).
- Opens a modal with fields: `name`, `slug`, `website`, `criticality` (radio: tier_1 / tier_2 / tier_3).
- **Auto-slug behavior:** the slug field starts empty with `userTouched: false`. Every keystroke in the name field regenerates the slug as `name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "")` — but only while `userTouched` is false. The first keystroke in the slug field flips `userTouched: true` and stops the auto-sync. Once the user takes over, we don't fight them.
- Submit → `POST /vendors`, refresh the supply-chain dashboard, close modal. 409 on slug → inline field error ("a vendor with that slug already exists"). 422 on slug regex → inline field error ("slug must be lowercase, hyphenated").
- Each row in `VendorTable` gets a **trash icon** (admin only). Two-step delete:
  1. First click → `DELETE /vendors/:id` (no force). If 204, row vanishes.
  2. If 409 with blast-radius payload → render a confirm dialog: *"This vendor maps to **N libraries** and **M detections**. Deleting will orphan the libraries (they'll appear in Unmapped). Continue?"* — Cancel / Delete buttons.
  3. Confirm → `DELETE /vendors/:id?force=true`. On 204, refresh dashboard.

### 6.2 Domain inventory UI (`pages/Assets.tsx`)

The page is currently a stub (`<h1>Assets</h1>` only). Replace with a real list:

- Header: title + **"+ Add Domain"** button (any logged-in user).
- Table columns: `Domain` (name + URL), `Type` (badge), `Last scan` (relative time), `Status` (pill from latest `ScanJob`: pending / running / done / failed), `Detections` (count), Actions (Scan now, Delete).
- **Add Domain modal:** fields `name` (required, free text), `url` (required, validated against `^https?://`). On submit → `POST /assets` with `type: "domain"`. Modal closes on success. The auto-enqueued scan appears in the table within seconds.
- **Polling:** the page polls `GET /assets` every 5s while any visible row is in `pending` or `running`. Stops polling when all rows are terminal.
- **Scan now** button → `POST /assets/:id/scan` (no body — defaults to `web_recon` for domain type).
- **Delete** button → `DELETE /assets/:id` (existing soft-delete). Confirm dialog: *"Soft-delete asset? Detections will be removed."*

### 6.3 Asset detail drawer

Clicking a row anywhere except an action button opens a slide-in drawer (mirrors `UnmappedDrawer` on the Vendors page — same animation, same close-on-overlay-click pattern). The drawer fetches `GET /assets/:id/detections` and `GET /assets/:id/scan-jobs?limit=5` in parallel and renders:

- **Asset summary** — name, URL, type, last_scan_at, deleted_at (if any), team (if assigned).
- **Detections section** — grouped by vendor. Each group:
  - Header: vendor tier chip + name + slug. Clicking the name navigates to `/vendors` filtered to that row.
  - Evidence rows: `signal_type → signal_value`, with `first_seen_at` / `last_seen_at`. E.g.:
    - `header (cf-ray) → "8a1f3c..."`  · seen 2026-04-25 · first 2026-04-21
    - `tls_issuer → "Cloudflare, Inc."` · seen 2026-04-25 · first 2026-04-21
    - `script_src → "https://js.stripe.com/v3"` · seen 2026-04-25 · first 2026-04-25
- **Scan history** — last 5 scan jobs: type, status, started_at, completed_at, duration, `error_message` if failed.

If detections are empty (scan hasn't completed yet, or zero matches), show a polite empty state: *"No detections yet — scan is pending or no fingerprints matched."*

### 6.4 API client additions

- `frontend/src/api/vendors.ts` (extend): `createVendor(input)`, `deleteVendor(id, force?)`.
- `frontend/src/api/assets.ts` (new file — assets aren't wired in the frontend at all today): `listAssets(params)`, `getAsset(id)`, `createAsset(input)`, `deleteAsset(id)`, `scanAsset(id, type?)`, `listScanJobs(id)`, `listDetections(id)`.

Both modules go through `apiClient` from `api/client.ts` (existing axios instance, `withCredentials: true`).

### 6.5 Navigation / sidebar

No changes. Assets entry already exists in the sidebar; we're just making the page real.

---

## 7. Testing

### 7.1 Backend unit tests (SQLite in-memory)

- `test_vendors_create.py` — POST happy path, slug uniqueness 409, slug regex 422, name uniqueness 409, non-admin 403.
- `test_vendors_delete.py` — empty vendor 204; vendor with libraries 409 + blast-radius body; vendor with detections 409; force=true cascades libraries to NULL and removes detections; non-admin 403.
- `test_web_fingerprints.py` — YAML loads, signals compile, schema validation rejects malformed entries.
- `test_web_recon_match.py` — given a synthetic `RawObservation`, verify match collection, first-match-per-(vendor,signal_type) rule, and that auto-create reuses an existing vendor when the slug is present.
- `test_scan_dispatch.py` — dispatcher routes job types to correct tasks; unknown type raises.

### 7.2 Backend integration tests (MySQL + Redis)

- `test_web_recon_e2e.py` — full path with `httpx.MockTransport`: POST asset → scan job runs → fingerprints match canned response → detections persisted → vendor auto-created → re-running scan updates `last_seen_at` not duplicates.
- `test_assets_scan_endpoint.py` — `POST /assets/{id}/scan` enqueues (mock celery `.delay`), creates correct `ScanJob` row, returns 202 with body shape.
- `test_assets_detections_endpoint.py` — verifies grouping shape + ordering.
- `test_vendor_delete_force.py` — full transaction across libraries + detections in MySQL.

### 7.3 Frontend tests (Vitest + Testing Library)

- `AddVendorModal.test.tsx` — auto-slug regenerates while untouched, stops on user keystroke, submits correct payload, surfaces 409 inline.
- `VendorDeleteFlow.test.tsx` — first-click deletes when blast radius is zero; on 409, dialog appears with counts; confirm sends force=true.
- `AddDomainModal.test.tsx` — URL validation, submit shape.
- `AssetsPage.test.tsx` — renders table, polls while pending, stops polling at terminal.
- `AssetDetailDrawer.test.tsx` — renders detections grouped by vendor, scan history block, empty state.

### 7.4 Manual / browser QA

- Add a real domain (use a personal site or `example.com` clone) — verify scan runs, detections appear, drawer renders evidence.
- Add a vendor manually — verify it appears in the table, can be patched, can be deleted (empty case).
- Try to delete a vendor with libraries — verify 409 + force flow works.
- Stop a beat worker, advance time, restart — verify weekly refresh fires.

---

## 8. Migrations & File Map

### 8.1 Alembic migration

One new revision (sequenced after `21ecbd24fde1_risk_knowledge_graph`):

- Create `vendor_detections` table with the schema in §2.1.
- Add `web_recon` value to the existing `ScanJobType` ENUM (MySQL ENUM alteration).
- Reverse migration drops the table and removes the enum value.

### 8.2 New files

```
backend/
  app/scanning/web_recon.py
  app/scanning/web_fingerprints.yaml
  app/services/scan_dispatch.py
  app/models/detection.py                      # VendorDetection + DetectionSignalType
  app/schemas/detection.py
  app/schemas/asset.py                         # extend with detection grouping schema
  workers/web_recon.py
  alembic/versions/<id>_vendor_detections_and_web_recon.py
  tests/test_vendors_create.py
  tests/test_vendors_delete.py
  tests/test_web_fingerprints.py
  tests/test_web_recon_match.py
  tests/test_scan_dispatch.py
  tests/integration/test_web_recon_e2e.py
  tests/integration/test_assets_scan_endpoint.py
  tests/integration/test_assets_detections_endpoint.py
  tests/integration/test_vendor_delete_force.py

frontend/
  src/api/assets.ts
  src/components/vendors/AddVendorModal.tsx
  src/components/vendors/VendorDeleteDialog.tsx
  src/components/assets/AssetTable.tsx
  src/components/assets/AddDomainModal.tsx
  src/components/assets/AssetDetailDrawer.tsx
  src/components/assets/ScanStatusPill.tsx
  src/components/assets/AssetTable.test.tsx
  src/components/assets/AddDomainModal.test.tsx
  src/components/assets/AssetDetailDrawer.test.tsx
  src/components/vendors/AddVendorModal.test.tsx
  src/components/vendors/VendorDeleteDialog.test.tsx
```

### 8.3 Modified files

```
backend/
  app/main.py                          # (no change; routers already registered)
  app/api/v1/vendors.py                # + POST, + DELETE
  app/api/v1/assets.py                 # fix scan trigger to dispatch; add /detections
  app/models/asset.py                  # + ScanJobType.web_recon
  app/models/__init__.py               # + VendorDetection re-export
  app/schemas/vendor.py                # + VendorCreate
  workers/celery_app.py                # + recon queue route, + beat entry, + include
  app/scanning/__init__.py             # + web_recon import (if needed)

frontend/
  src/api/vendors.ts                   # + createVendor, + deleteVendor
  src/pages/Vendors.tsx                # + AddVendor button, + delete trash icons, modal/dialog wiring
  src/pages/Assets.tsx                 # full rewrite from stub to real list
  src/components/Sidebar.tsx           # (no change; Assets entry already exists)
```

---

## 9. Out of Scope

- **JS execution / headless browser scanning.** Static HTML only. Vendors injected purely through dynamically-loaded JS will be missed. Future pillar.
- **Deep crawl.** One GET per asset. Multi-page recon (sitemap-driven, link-following) is a future pillar.
- **HTTP authentication / SSO flows.** Public-facing pages only.
- **IP range / CIDR scanning.** `AssetType.ip_range` and `cidr` are unaffected by this work.
- **Wappalyzer-data importer.** Curated YAML only for v1.
- **"Auto-created vendor" review queue.** Auto-creation goes live immediately with the YAML-defined criticality. A review-pending workflow could be added later if false positives become a real problem.
- **Detection deduplication across assets.** Each (asset, vendor, signal_type, signal_value) is its own row. We don't try to roll up "Cloudflare detected on 12 assets" — that's a dashboard concern, not a model concern, and the supply-chain dashboard already aggregates by vendor.
- **Web-recon Redis caching.** Each scan IS the network call; no enrichment cache layer. Bounded by the 10s timeout per asset.
- **Bulk vendor import / CSV.** Out of scope; one at a time through the modal.

---

## 10. Spec Coverage Check

| Requirement | Section |
|---|---|
| Add a vendor manually | §4.1 (POST), §6.1 (modal), §7.1 (tests) |
| Remove a vendor (safe) | §4.1 (DELETE force), §2.2 (FK behavior), §6.1 (force dialog) |
| Add a domain | §4.4 (POST asset side-effect), §6.2 (modal) |
| Scan domain for vendors | §3 (recon module), §4.2 (manual trigger), §5.4 (weekly beat) |
| See evidence behind a detection | §2.1 (signal_value column), §4.3 (detections endpoint), §6.3 (drawer) |
| Auto-create new vendors on detection | §3.2 step 8, §3.3 (visibility) |
| Don't break existing flows | §1 (bug fix bundled), §2 (no changes to vendors/assets), §6.5 (no sidebar change) |
