# Web Libraries Pillar — Design Spec

**Date:** 2026-05-20
**Pillar:** Web Libraries (third-party client-side JS/CSS inventory + known-vuln flags)
**Depends on:** Web Reconnaissance pillar (existing `run_web_recon` pipeline)
**Status:** Draft for implementation

## Goal

For every domain asset, maintain an inventory of the third-party JavaScript and CSS libraries the live site loads in the browser — with version, source URL, supply-chain posture (CDN vs self-hosted, SRI presence), repository/homepage link, per-page presence, first/last seen timestamps, and known-vulnerability flags resolved against the Retire.js database.

This is a third concept, distinct from:
- `vendor_detections` — service-level ("uses Cloudflare/Stripe"), coarse, no version
- `libraries` — server-side SBOM from Syft scans (npm/pypi/maven/gem packages of backend deps)

V1 is inventory + Retire.js-style known-vuln flags. License detection, aggregated cross-asset advisories, and automated alerting are out of scope.

## Architecture

A new pillar called **Web Libraries** sits parallel to vendor detection inside the existing web-recon pipeline. It reuses every page fetch already performed; the only new per-scan work is a matcher pass and a couple of DB writes.

```
Celery beat (daily 04:00 UTC)
  └─ refresh_retire_js_db ─→ Redis: ccc:retire_js (parsed dict, TTL 48h)

run_web_recon (per asset, per page) ─┐
  ├─ existing: vendor fingerprints   │
  │                                  │
  └─ NEW: match_web_libraries(obs)   │
        │  uses Retire.js patterns   │
        │  on script_src URLs +      │
        │  filenames (URI extractors)│
        ▼                            │
   persist_web_libraries ────────────┘
        │
        ├─→ upsert web_libraries  (asset_id, name, version)
        ├─→ refresh web_library_vulnerabilities  (delete+insert per lib)
        └─→ upsert web_library_page_appearances  (link to scan_page_result)
```

### New components

1. **`app/scanning/retire_cache.py`** — Redis-backed loader for the Retire.js DB, same pattern as `kev_cache.py` / `eol_cache.py`. Falls back to a vendored snapshot when Redis is empty.
2. **`workers/enrichment.py`** — new `refresh_retire_js_db` Celery task, daily beat at 04:00 UTC.
3. **`app/scanning/web_libraries.py`** — matcher + persistence. Called from `run_web_recon_async` after the existing fingerprint match per page.
4. **`app/scanning/library_metadata.yaml`** — curated repo/homepage map keyed by Retire.js library name. ~50 entries to start; extend as needed.
5. **`app/scanning/retire_js_fallback.json`** — vendored Retire.js snapshot committed to the repo for first-boot / Redis-empty resilience.
6. **`app/api/v1/web_libraries.py`** — new router for the global `/web-libraries` endpoints. The per-asset endpoint `GET /assets/{id}/web-libraries` is added to the existing `app/api/v1/assets.py` to mirror the pattern of `GET /assets/{id}/detections`.
7. **`app/schemas/web_library.py`** — pydantic schemas.
8. **`frontend/src/pages/WebLibraries.tsx`** — new top-level page.
9. **`frontend/src/api/webLibraries.ts`** — typed axios client.

### Integration point

Inside `run_web_recon_async` in `app/scanning/web_recon.py:451`, after `match_fingerprints` and before `persist_detections`, run the matcher once per page and accumulate `(scan_page_result_id, matches)` tuples. At end of scan, call `persist_web_libraries` once.

To obtain the `scan_page_result_id` for each page, modify `_persist_page_result` (currently returns `None`) to return the inserted row's primary key. Existing callers ignore the return value, so this is a backwards-compatible change.

### Explicitly out of scope (V1)

- License detection for client-side libs (Retire.js doesn't ship licenses; would need separate npm/cdnjs lookup).
- Retire.js `filecontent` / `hashes` / `func` extractors — these require fetching JS bodies and/or browser execution; URI + filename extractors are V1.
- Aggregated cross-asset advisories page / dashboard.
- Automated alerting (Slack/email) on newly-detected CVE libraries.
- Removing stale rows on rescan; V1 leaves disappeared libs in place with their last `last_seen_at` so disappearances are visible.

## Data model

Three new tables, following existing CCC patterns (`BigIntegerPK`, `__table_args__` indexes, `last_seen_at`/`first_seen_at` timestamps). All three added to `app/models/__init__.py`. Single Alembic migration creates all three.

### `web_libraries`

One row per `(asset, library name, version)` detected.

| column | type | notes |
|---|---|---|
| `id` | BigIntegerPK | PK |
| `asset_id` | FK → assets.id, ON DELETE CASCADE | |
| `library_name` | String(100) | normalized lowercase, matches Retire.js key (e.g. `jquery`) |
| `version` | String(50) nullable | extracted by Retire.js URI extractor; null if version unknown but lib detected |
| `repository_url` | String(500) nullable | from `library_metadata.yaml` |
| `homepage_url` | String(500) nullable | from `library_metadata.yaml` |
| `is_self_hosted` | Boolean | true if source host equals or is subdomain of asset's host |
| `has_sri` | Boolean | true if any `<script>`/`<link>` tag for this lib carried an `integrity=` hash |
| `source_url` | String(1000) | first URL we saw this lib loaded from |
| `is_vulnerable` | Boolean default false | true iff `web_library_vulnerabilities` has any rows |
| `severity_max` | Enum(low/medium/high/critical) nullable | highest CVE severity among vulns; null if not vulnerable |
| `first_seen_at` | TIMESTAMP | |
| `last_seen_at` | TIMESTAMP | |

- `UNIQUE (asset_id, library_name, version)`
- Indexes: `asset_id`, `is_vulnerable`, `library_name`

### `web_library_vulnerabilities`

Refreshed every scan (delete-then-insert per parent row); not historical. CVE data comes from Retire.js's `vulnerabilities` block per library after narrowing by `version`.

| column | type | notes |
|---|---|---|
| `id` | BigIntegerPK | PK |
| `web_library_id` | FK → web_libraries.id, ON DELETE CASCADE | |
| `identifier` | String(50) | `CVE-2020-23064`, or `RETIRE-N` when no CVE assigned |
| `severity` | Enum(low/medium/high/critical) | from Retire.js `severity` field |
| `summary` | String(500) | from Retire.js `identifiers.summary` |
| `info_url` | String(500) nullable | first entry from Retire.js `info[]` |

- Index: `web_library_id`

### `web_library_page_appearances`

Which crawled pages actually loaded each library.

| column | type | notes |
|---|---|---|
| `id` | BigIntegerPK | PK |
| `web_library_id` | FK → web_libraries.id, ON DELETE CASCADE | |
| `scan_page_result_id` | FK → scan_page_results.id, ON DELETE CASCADE | |
| `first_seen_at` | TIMESTAMP | |
| `last_seen_at` | TIMESTAMP | |

- `UNIQUE (web_library_id, scan_page_result_id)`
- Upsert pattern: on collision, bump `last_seen_at`.

### `library_metadata.yaml`

Curated repo/homepage map. Sample:

```yaml
- name: jquery
  display_name: jQuery
  repository: https://github.com/jquery/jquery
  homepage: https://jquery.com
- name: react
  display_name: React
  repository: https://github.com/facebook/react
  homepage: https://react.dev
- name: bootstrap
  display_name: Bootstrap
  repository: https://github.com/twbs/bootstrap
  homepage: https://getbootstrap.com
```

Loaded once at startup into a dict; lookup is `name → (display_name, repository, homepage)`. Missing entries → `display_name` falls back to `library_name`, repo/homepage columns are null. The library still gets a row regardless.

## Retire.js sync & matcher

### Sync task (`workers/enrichment.py`)

```python
@celery_app.task(name="workers.enrichment.refresh_retire_js_db")
def refresh_retire_js_db():
    url = "https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-master.json"
    resp = httpx.get(url, timeout=30.0)
    data = resp.json()
    redis.set("ccc:retire_js", json.dumps(data), ex=48*3600)
```

- Scheduled daily 04:00 UTC via `celery_app.conf.beat_schedule` (same pattern as `refresh_kev_feed`).
- On worker startup or scan time, if Redis key is absent, the vendored fallback `app/scanning/retire_js_fallback.json` is loaded so scans don't fail in dev or after Redis flushes.
- Apache-2.0 licensed source data, compatible with the project.

### Loader (`app/scanning/retire_cache.py`)

- `get_retire_db() -> dict` reads `ccc:retire_js` from Redis; falls back to the vendored JSON file.
- Returns a parsed dict shaped like Retire.js: `{ library_name: { extractors: {...}, vulnerabilities: [...] } }`.
- Module-level cache around the parsed result to avoid repeated JSON decode within a worker process; invalidated by a 1-hour wall-clock TTL so daily beat refreshes are picked up by long-running workers.

### Matcher (`app/scanning/web_libraries.py`)

```python
@dataclass(frozen=True)
class WebLibraryMatch:
    library_name: str
    version: str | None
    source_url: str
    has_sri: bool
    is_self_hosted: bool

def match_web_libraries(
    obs: RawObservation,
    asset_host: str,
    sri_map: dict[str, bool],
    db: dict,
) -> list[WebLibraryMatch]: ...
```

Algorithm per page:

1. Iterate `obs.script_srcs` and `obs.link_hrefs` (CSS counts).
2. For each URL, for each Retire.js library:
   - Try `extractors.uri` regexes. First match wins; capture group 1 is the version.
   - If no URI match, try `extractors.filename` against the URL's path basename.
3. On match: build `WebLibraryMatch(name, version, source_url, has_sri=sri_map.get(url, False), is_self_hosted=host_matches(url, asset_host))`.
4. Dedupe within a page by `(library_name, version)`; keep the first `source_url`.

### SRI map

Today's parser (`parse_html_assets` in `web_recon.py:87`) drops everything but `src`/`href`. Extend it to return a third value: `{url: has_integrity_bool}`. Tags injected dynamically (Playwright path) get `has_sri=False` — we can't inspect the constructed `<script>` element from a network request. **V1 limitation:** dynamic scripts always carry `has_sri=False`.

### Vulnerability resolution

After matching, for each `(library_name, version)`:

- Walk `retire_db[library_name].vulnerabilities[]`.
- A vuln applies if `version` satisfies the `atOrAbove` / `below` / `atOrBelow` range.
- Use `packaging.version.parse` for SemVer-ish comparison; fall back to string equality on parse failure and log a warning.
- Output a list of `{identifier, severity, summary, info_url}` per library; the persistence layer fills `web_library_vulnerabilities`.

### Persistence (`app/scanning/web_libraries.py`)

```python
async def persist_web_libraries(
    db: AsyncSession,
    asset_id: int,
    matches_per_page: list[tuple[int, list[WebLibraryMatch]]],
    metadata_map: dict[str, tuple[str, str | None, str | None]],
    retire_db: dict,
) -> None: ...
```

Three passes:

1. **Upsert `web_libraries`** keyed on `(asset_id, library_name, version)`. On insert, populate `repository_url`/`homepage_url` from `metadata_map`; on update, refresh `last_seen_at` only.
2. **Refresh vulns**: delete existing `web_library_vulnerabilities` for each affected `web_library_id`, insert the freshly resolved list, then update parent's `is_vulnerable` + `severity_max`.
3. **Upsert `web_library_page_appearances`** for each `(web_library_id, scan_page_result_id)` from the per-page matches list. On collision, bump `last_seen_at`.

### Stale-library handling

If a library was previously detected on this asset but no longer matches on any page in this scan, V1 leaves the row in place with its old `last_seen_at` so disappearances are visible by stale timestamp. We do not delete or mark removed in V1 — a "stale > 30d" filter on the UI handles that read-side. This differs from `vendor_detections`, which also doesn't delete.

## API surface

Two router files:

- `app/api/v1/assets.py` — extend with `GET /assets/{asset_id}/web-libraries` (per-asset, drawer).
- `app/api/v1/web_libraries.py` — new file with `GET /web-libraries` (paginated, page) and `GET /web-libraries/{id}` (single).

Both mounted on the `/api/v1` aggregator in `app/main.py`. All routes require `get_current_user` (read) — no admin-only writes in V1; everything is scanner-populated.

### `GET /assets/{asset_id}/web-libraries` (drawer)

Returns the libraries detected on a single asset, grouped for display.

```json
{
  "libraries": [
    {
      "id": 42,
      "library_name": "jquery",
      "display_name": "jQuery",
      "version": "3.6.0",
      "repository_url": "https://github.com/jquery/jquery",
      "homepage_url": "https://jquery.com",
      "is_self_hosted": false,
      "has_sri": false,
      "source_url": "https://code.jquery.com/jquery-3.6.0.min.js",
      "is_vulnerable": true,
      "severity_max": "medium",
      "first_seen_at": "2026-05-12T18:30:00Z",
      "last_seen_at": "2026-05-20T18:30:00Z",
      "vulnerabilities": [
        {
          "identifier": "CVE-2020-23064",
          "severity": "medium",
          "summary": "Cross-site scripting in jQuery <3.5.0…",
          "info_url": "https://github.com/jquery/jquery/security/advisories/…"
        }
      ],
      "page_appearances": [
        { "url": "https://example.com/", "first_seen_at": "…", "last_seen_at": "…" },
        { "url": "https://example.com/checkout", "first_seen_at": "…", "last_seen_at": "…" }
      ]
    }
  ]
}
```

- Sort: vulnerable first (by `severity_max` desc: critical → low), then alphabetical by `display_name`.
- One DB round-trip: single `select` with `selectinload` for `vulnerabilities` and `page_appearances`.
- 404 if asset doesn't exist or `deleted_at` is set.

### `GET /web-libraries` (page)

Paginated list across all assets.

```
?vulnerable=true|false
?library_name=jquery
?severity=critical,high
?asset_id=123
?page=1&page_size=50
```

Response:

```json
{
  "items": [
    {
      "id": 42,
      "asset": { "id": 12, "name": "example.com", "url": "https://example.com" },
      "library_name": "jquery",
      "display_name": "jQuery",
      "version": "3.6.0",
      "is_vulnerable": true,
      "severity_max": "medium",
      "vulnerability_count": 1,
      "is_self_hosted": false,
      "has_sri": false,
      "last_seen_at": "…"
    }
  ],
  "total": 287,
  "page": 1,
  "page_size": 50
}
```

- Filters combine with `AND`. `severity=critical,high` is a comma list (matches existing CCC pattern for multi-value filters).
- Default sort: `last_seen_at desc`. Spec leaves room for a follow-up `sort_by` param.
- `page_size` default 50, max 200 (clamped server-side).
- Flattened row shape (no nested vulns); the drawer endpoint serves the deep view.

### `GET /web-libraries/{id}`

Full detail for one row — same shape as the per-asset endpoint's element. Useful when linking directly from another surface in the future.

### Schemas

In `app/schemas/web_library.py`: `WebLibraryOut`, `WebLibraryVulnOut`, `WebLibraryPageAppearanceOut`, `WebLibraryListItem`, `WebLibraryListResponse`. Follow patterns in `app/schemas/dashboard.py` and `app/schemas/vendor.py`.

## Frontend

### Drawer section (`AssetDetailDrawer.tsx`)

New section inserted between **Detections** and **Recent Scans**, titled "Third-Party Libraries". Fetches `GET /assets/{id}/web-libraries` on mount alongside the existing parallel `Promise.all`.

Per-library card (matches existing Detections card style — slate-900 bg, border, padded list items):

```
┌─────────────────────────────────────────────────┐
│ [CRITICAL] jQuery  3.6.0   ↗repo  ↗site         │   ← title row
│ ─────────────────────────────────────────────── │
│ CDN · code.jquery.com · no SRI                  │   ← posture row
│                                                  │
│ ⚠ 1 known vulnerability                         │   ← collapsible
│   CVE-2020-23064  medium                        │
│   Cross-site scripting in jQuery <3.5.0…  ↗     │
│                                                  │
│ Loaded on 2 pages ▼                              │   ← collapsible
└─────────────────────────────────────────────────┘
```

- **Severity chip** (left of title): only shown if `is_vulnerable`. Colors: critical=red-900, high=orange-900, medium=amber-900, low=slate-700. No chip when clean — keeps the visual quiet for non-vuln rows.
- **Repo / site links**: small `↗` icons next to the name, rendered only when `repository_url` / `homepage_url` are non-null. `target="_blank" rel="noreferrer"`.
- **Posture row** (single line): `"CDN · code.jquery.com · no SRI"` or `"self-hosted · /assets/jquery.min.js · SRI ✓"`. Dots are bullets, muted slate-500.
- **Vulnerabilities**: collapsed by default, expanded with chevron. Each row is `identifier · severity · summary` with `info_url` link if present.
- **Page appearances**: collapsed by default. Shows crawled URLs with `last_seen_at`.
- **Empty state**: "No third-party libraries detected. Scan is pending or no matches in the Retire.js DB."
- **Sort order**: vulnerable first (by severity), then alphabetical — matches API.

No new component file for V1; keep the rendering inline in the drawer to match how Detections is rendered today. Refactor to a `<WebLibraryCard>` only if/when the drawer grows further.

### Top-level page (`/web-libraries`)

New route in `App.tsx` under the same `<AuthGuard>`. Nav item added to the existing sidebar after **Dependencies** so the SCA "Dependencies" page (server-side libs) and "Web Libraries" page (client-side libs) sit next to each other and the distinction is visible at-a-glance.

```
┌────────────────────────────────────────────────────────────────────┐
│ Web Libraries                                                       │
│ ┌──────────┐ ┌─────────────┐ ┌──────────────┐ ┌───────────────┐    │
│ │ Search…  │ │ Severity ▼  │ │ Asset ▼      │ │ ☑ Vulnerable  │    │
│ └──────────┘ └─────────────┘ └──────────────┘ └───────────────┘    │
│                                                                     │
│ Library      Version  Asset        Posture     Vulns   Last seen    │
│ ───────────────────────────────────────────────────────────────────│
│ ⚠ jQuery     3.6.0    example.com  CDN, no SRI  1 med   2h ago   ↗ │
│   React      18.2.0   example.com  CDN, no SRI  —       2h ago   ↗ │
│   Bootstrap  4.5.0    foo.io       self-host    —       1d ago   ↗ │
│ ⚠ Angular    1.5.0    foo.io       CDN, SRI ✓   3 high  1d ago   ↗ │
│                                                                     │
│              ◀ Page 1 of 6 ▶    Showing 1–50 of 287                 │
└────────────────────────────────────────────────────────────────────┘
```

- **Filter bar**: free-text search on `library_name`, severity multi-select, asset dropdown (populated lazily from existing `/assets` list), "Vulnerable only" toggle. All filters reflect into the URL as query params so links are shareable and refresh-stable.
- **Table**: sortable by `last_seen_at` (default). Other columns are not client-side sortable in V1; API handles ordering.
- **Row click**: opens `AssetDetailDrawer` for that row's asset with `assetId` set, scrolling to the libraries section.
- **Warning glyph (⚠)**: leftmost on vulnerable rows; colored by `severity_max`.
- **Polling**: none. Asset list already polls during pending scans; this page is a static report.
- **Empty state**: "No third-party libraries match these filters." with a "Clear filters" button when filters are active.

### Files added

- `frontend/src/pages/WebLibraries.tsx`
- `frontend/src/api/webLibraries.ts`
- Route + sidebar nav entry in `App.tsx` and layout component

No new shared components — table follows the pattern in `pages/Vendors.tsx` / `pages/Assets.tsx`.

## Testing

Strict TDD per existing CCC convention: failing test → run, see fail → implement → run, see pass → commit. One commit per task. Backend tests use SQLite in-memory + `conftest.py` fixtures (`db`, `admin_user`, `admin_token`, `client`); never `DEV_AUTH_BYPASS`.

### Backend unit tests (no infra needed)

- `tests/test_retire_cache.py`
  - `get_retire_db` returns Redis value when set; falls back to vendored snapshot when absent.
  - Parsing handles known-shape entries; logs and skips malformed entries without crashing.

- `tests/test_web_libraries_matcher.py`
  - URI extractor: matches `https://code.jquery.com/jquery-3.6.0.min.js` → `("jquery", "3.6.0")`.
  - Filename extractor: matches `https://example.com/assets/bootstrap-4.5.0.min.js` → `("bootstrap", "4.5.0")`.
  - No match returns empty list (e.g. random analytics script).
  - Dedup within a page: same lib loaded twice → one match, `source_url` is first occurrence.
  - `is_self_hosted` true when source host equals or is subdomain of asset host; false for cross-origin.
  - `has_sri` true when URL is in the SRI map with value `True`; false otherwise.
  - `link_href` CSS detection works (Bootstrap CSS via `<link>`).

- `tests/test_web_libraries_vuln_resolver.py`
  - Version inside `atOrAbove` / `below` range → vuln emitted.
  - Version outside range → no vuln.
  - Multiple vulns for same lib → all emitted.
  - Unparseable version → no vuln, warning logged (not raised).
  - `null` version → no vuln resolution attempted.

- `tests/test_web_libraries_persistence.py`
  - First scan: inserts `web_libraries` + child vulns + page appearances; `first_seen_at == last_seen_at`.
  - Re-scan with same matches: `last_seen_at` advances; row count unchanged; vuln rows recomputed (delete+insert).
  - Re-scan where lib disappears: original row stays; `last_seen_at` is unchanged (stale).
  - `is_vulnerable` / `severity_max` derived correctly from child vuln rows.
  - `repository_url` / `homepage_url` populated from metadata map; null when missing.

- `tests/test_web_libraries_routes.py`
  - `GET /assets/{id}/web-libraries` returns sorted list (vulnerable first by severity), with vulns + page appearances inline.
  - 404 for unknown / soft-deleted asset.
  - Requires auth: 401 without cookie.
  - `GET /web-libraries` paginates; filters by `vulnerable=true`, `library_name`, `severity=critical,high`, `asset_id` (each in isolation + combined).
  - `page_size` clamped to 200.
  - `GET /web-libraries/{id}` returns deep shape; 404 unknown id.

- `tests/test_parse_html_assets_sri.py` (extends existing parser)
  - Returns `has_integrity=True` for `<script src="…" integrity="sha384-…">`.
  - False when attribute absent or empty.
  - Same for `<link>` tags.

### Backend integration test (MySQL + Redis)

- `tests/integration/test_web_recon_libraries_e2e.py`
  - Seed a fixture HTML response containing a vulnerable library (jQuery 1.7) + a clean library (a version with no vulnerabilities in the seeded Retire.js stub).
  - Run `run_web_recon_async` against a mock httpx client + a Retire.js DB stub written to Redis.
  - Assert `web_libraries`, `web_library_vulnerabilities`, `web_library_page_appearances` rows persisted with expected values.
  - Assert the vulnerable library has `is_vulnerable=True` and the clean library does not.

### Frontend tests (jsdom)

- `WebLibraries.test.tsx`
  - Renders list from mocked API response.
  - Filters update query params and trigger refetch.
  - Empty state renders when API returns `[]`.
  - Vulnerable row shows severity glyph; clean row does not.

- `AssetDetailDrawer.test.tsx` (extend existing)
  - "Third-Party Libraries" section renders when API returns libraries; collapsed CVE list expands on click.
  - Empty state renders when API returns `[]`.
  - Repo/site links render only when URLs present.

### Not tested in V1

- Live network fetch of Retire.js DB (covered by manual smoke after first beat run + fallback test).
- Playwright dynamic-script SRI inspection (deliberate V1 limitation).
- License detection (out of scope).
