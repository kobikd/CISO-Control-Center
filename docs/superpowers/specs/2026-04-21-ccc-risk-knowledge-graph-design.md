# CCC Risk Knowledge Graph — Design

**Date:** 2026-04-21
**Builds on:** `2026-04-19-ccc-foundation-design.md`
**Scope:** Elevate CCC from a developer tool to a CISO-level risk view by adding vendor grouping, transitive dependency tracking, license classification, and internal ownership. Database schema, auto-mapping worker logic, and the Vendors / Supply Chain dashboard layout.

---

## 1. Goals

- A CISO landing page that answers three questions in under ten seconds: *who's breached right now, what's the blast radius, who owns the fix.*
- Every library row resolvable back to a vendor, a license, and a team — even for transitive dependencies.
- Automatic vendor mapping with a learning loop (unmapped packages surface in UI, operator maps them once, future scans resolve).

Non-goals for this spec: SLA tracking, remediation ticketing beyond the Jira-key field, threat-intel correlation beyond CISA KEV and endoflife.date.

---

## 2. Schema Changes

### 2.1 New table: `vendors`

| Column | Type | Constraints | Notes |
|---|---|---|---|
| `id` | BIGINT PK | auto-increment | |
| `name` | VARCHAR(255) | UNIQUE, NOT NULL | display name — "AWS", "Okta" |
| `slug` | VARCHAR(100) | UNIQUE, NOT NULL | url-safe identifier |
| `website` | VARCHAR(512) | nullable | |
| `criticality` | ENUM(`tier_1`, `tier_2`, `tier_3`) | NOT NULL, default `tier_3` | tier_1 = identity/infra, tier_2 = important, tier_3 = other |
| `breach_status` | ENUM(`none`, `disclosed`, `active_incident`) | NOT NULL, default `none` | `active_incident` → dashboard incident banner |
| `breach_disclosed_at` | TIMESTAMP | nullable | when the breach went public |
| `breach_notes` | TEXT | nullable | short summary shown on dashboard |
| `created_at` | TIMESTAMP | default NOW | |
| `updated_at` | TIMESTAMP | on update | |

Indexes: `ix_vendors_breach_status`.

### 2.2 New table: `vendor_package_mappings`

Persists the Tier-1 exact-match rules for the resolver. Seeded from `vendor_map.yaml`, mutable via admin UI.

| Column | Type | Constraints | Notes |
|---|---|---|---|
| `id` | BIGINT PK | auto-increment | |
| `ecosystem` | ENUM(`npm`, `pypi`, `maven`, `gem`) | NOT NULL | |
| `package_name` | VARCHAR(255) | NOT NULL | exact match, case-sensitive |
| `vendor_id` | BIGINT | FK → `vendors.id` ON DELETE CASCADE, NOT NULL | |
| `created_by_user_id` | BIGINT | FK → `users.id` ON DELETE SET NULL, nullable | NULL = seeded from YAML |
| `created_at` | TIMESTAMP | default NOW | |

Unique constraint: `(ecosystem, package_name)`. The worker loads all rows into `EXACT_MAP` at startup and refreshes every ~15 minutes.

### 2.3 New table: `teams`

| Column | Type | Constraints | Notes |
|---|---|---|---|
| `id` | BIGINT PK | auto-increment | |
| `name` | VARCHAR(255) | UNIQUE, NOT NULL | "Payments Platform", "Identity" |
| `slug` | VARCHAR(100) | UNIQUE, NOT NULL | |
| `slack_channel` | VARCHAR(100) | nullable | `#sec-payments` |
| `jira_project_key` | VARCHAR(50) | nullable | `PAY` |
| `contact_email` | VARCHAR(255) | nullable | team distribution list |
| `created_at` | TIMESTAMP | default NOW | |

Ownership lives on the asset. Libraries inherit team ownership transitively through their asset. No direct team FK on libraries.

### 2.4 Altered table: `assets`

Add:

| Column | Type | Constraints | Notes |
|---|---|---|---|
| `team_id` | BIGINT | FK → `teams.id` ON DELETE SET NULL | nullable — "unowned" is a valid (and surfaced) state |

### 2.5 Altered table: `libraries`

Existing `license_type` column is repurposed from free-text VARCHAR to ENUM (data migration: normalize existing values, unrecognized → `unknown`).

| Column | Type | Constraints | Notes |
|---|---|---|---|
| `vendor_id` | BIGINT | FK → `vendors.id` ON DELETE SET NULL | nullable; unresolved libs surface in "Unmapped" drawer |
| `license_type` | ENUM(`mit`, `apache_2_0`, `bsd_3_clause`, `bsd_2_clause`, `isc`, `gpl_2`, `gpl_3`, `lgpl`, `agpl`, `mpl_2_0`, `unlicense`, `proprietary`, `unknown`) | NOT NULL default `unknown` | type change from VARCHAR |
| `is_eol` | BOOLEAN | NOT NULL default FALSE | set by enrichment cache from endoflife.date |
| `is_actively_exploited` | BOOLEAN | NOT NULL default FALSE | set by enrichment cache from CISA KEV |
| `parent_library_id` | BIGINT | FK → `libraries.id` ON DELETE CASCADE, self-ref | NULL = direct dep; set = transitive |
| `depth` | TINYINT | NOT NULL default 0 | 0 = direct; 1..N = transitive depth, denormalized for filter performance |

Indexes added: `ix_lib_vendor` (vendor_id), `ix_lib_is_kev` partial on `is_actively_exploited = TRUE`, `ix_lib_is_eol` partial on `is_eol = TRUE`, `ix_lib_parent` (parent_library_id).

### 2.6 Design decisions

**License as enum, not free-text.** Catches GPL/AGPL contamination reliably. `unknown` and `proprietary` cover edge cases without losing the type guarantee.

**Transitive deps stored flat.** `parent_library_id` + `depth` on the existing `libraries` row, not a separate `library_dependencies` edge table. Blast-radius queries become a single indexed scan. Matches how Syft emits SBOMs — one row per (asset, package, version). If we ever need cross-asset transitive sharing, migrate to an edge table later.

**Ownership at the asset level only.** Adding `team_id` directly to libraries would create sync drift (which team owns a transitive dep shared by three assets from three teams?). Inheriting through the asset is simpler and correct for this product's scope.

---

## 3. Auto-Mapping Worker

### 3.1 Engine: Syft (required)

Syft is the SCA engine. Reasons: single binary covers npm / pypi / maven / gem, emits SPDX + CycloneDX with full dep graphs (edge list), and is maintained by Anchore. Direct-only scanners like `pip list` would make `parent_library_id` and `depth` dead columns.

Syft runs inside the worker container. Output consumed as CycloneDX JSON.

### 3.2 Vendor resolution — three-tier cascade

Precedence: **exact > prefix > CPE**. First hit wins. When two tiers produce *different* slugs (e.g. prefix says `vmware` for `org.springframework`, CPE says `apache`), log a `resolver_conflict` warning and expose it in the admin UI for review. Silent disagreement is the failure mode we want to avoid.

```python
# backend/app/scanning/vendor_resolver.py
from dataclasses import dataclass
from typing import Optional
import re
import logging

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class SBOMPackage:
    name: str            # "@aws-sdk/client-s3"
    version: str
    ecosystem: str       # npm | pypi | maven | gem
    cpe: Optional[str]   # "cpe:2.3:a:amazon:aws_sdk:3.600.0:*:*:*:*:*:*:*"
    purl: Optional[str]  # "pkg:npm/%40aws-sdk/client-s3@3.600.0"
    licenses: list[str]  # ["Apache-2.0"]


# Tier 1 — built at worker startup from a `vendor_package_mappings` table
# (seeded from vendor_map.yaml on bootstrap, mutated via admin UI).
# key: (ecosystem, normalized_package_name) -> vendor slug
EXACT_MAP: dict[tuple[str, str], str]

# Tier 2 — prefix / scope / group patterns
PREFIX_RULES: list[tuple[str, re.Pattern, str]] = [
    ("npm",   re.compile(r"^@aws-sdk/"),               "aws"),
    ("npm",   re.compile(r"^@okta/"),                  "okta"),
    ("npm",   re.compile(r"^@azure/"),                 "microsoft"),
    ("npm",   re.compile(r"^@google-cloud/"),          "google"),
    ("pypi",  re.compile(r"^azure-"),                  "microsoft"),
    ("pypi",  re.compile(r"^google-cloud-"),           "google"),
    ("maven", re.compile(r"^com\.amazonaws(\.|:)"),    "aws"),
    ("maven", re.compile(r"^com\.google\.cloud(\.|:)"),"google"),
    ("maven", re.compile(r"^org\.springframework(\.|:)"),"vmware"),
]

# Tier 3 — CPE vendor field aliases
CPE_VENDOR_ALIASES: dict[str, str] = {
    "amazon": "aws",
    "amazon_web_services": "aws",
    "google_llc": "google",
    "microsoft_corporation": "microsoft",
}

_CPE_RE = re.compile(r"^cpe:2\.3:a:([^:]+):")


def resolve_vendor(pkg: SBOMPackage, vendor_slugs: set[str]) -> Optional[str]:
    """Return vendor slug or None. vendor_slugs = slugs present in vendors table."""
    hits: list[tuple[str, str]] = []  # (tier_label, slug)

    if slug := EXACT_MAP.get((pkg.ecosystem, pkg.name)):
        if slug in vendor_slugs:
            hits.append(("exact", slug))

    for eco, rx, slug in PREFIX_RULES:
        if eco == pkg.ecosystem and rx.match(pkg.name) and slug in vendor_slugs:
            hits.append(("prefix", slug))
            break

    if pkg.cpe and (m := _CPE_RE.match(pkg.cpe)):
        raw = m.group(1).lower()
        slug = CPE_VENDOR_ALIASES.get(raw, raw)
        if slug in vendor_slugs:
            hits.append(("cpe", slug))

    if not hits:
        return None

    chosen_slug = hits[0][1]
    other_slugs = {h[1] for h in hits[1:] if h[1] != chosen_slug}
    if other_slugs:
        log.warning(
            "resolver_conflict pkg=%s:%s chosen=%s other=%s",
            pkg.ecosystem, pkg.name, chosen_slug, sorted(other_slugs),
        )
    return chosen_slug
```

### 3.3 Vendor map source of truth

DB-only. `backend/app/scanning/vendor_map.yaml` seeds the `vendors` table and `EXACT_MAP` on first boot — *idempotent insert, never overwrite*. All subsequent mutations go through the admin UI and hit the DB directly. No dual-write.

Unmapped packages (vendor_id = NULL after resolution) appear in the dashboard's "Unmapped Libraries" drawer. Admin clicks "map to Okta" → writes an EXACT_MAP row to the DB → next scan resolves automatically.

### 3.4 Enrichment caches (out-of-band)

Two Celery beat tasks populate Redis caches — no network calls during a scan:

- `refresh_kev_feed` — every 6h. Pulls CISA `known_exploited_vulnerabilities.json`, indexes CPE matches and `(vendor, product)` tuples. `kev_cache.contains(cpe, purl)` → bool, Redis lookup.
- `refresh_eol_data` — every 24h. Pulls endoflife.date per ecosystem/package. `eol_cache.is_eol(ecosystem, name, version)` → bool.

### 3.5 `run_sca_scan` — task skeleton

```python
# backend/workers/scans.py
@celery_app.task(bind=True, name="workers.scans.run_sca_scan")
def run_sca_scan(self, asset_id: int):
    with SessionLocal() as db:
        job = _open_scan_job(db, asset_id, ScanJobType.sca, self.request.id)
        try:
            asset = db.get(Asset, asset_id)
            sbom = sbom_tool.generate(asset)                 # Syft → SBOMPackage[] + edges
            vendor_slugs = {v.slug for v in db.scalars(select(Vendor)).all()}
            slug_to_id   = {v.slug: v.id for v in db.scalars(select(Vendor)).all()}

            # Pass 1 — upsert library rows
            lib_by_key: dict[tuple[str, str], int] = {}
            for pkg in sbom.packages:
                row = _upsert_library(
                    db, asset_id, pkg,
                    vendor_id=slug_to_id.get(vendor_resolver.resolve_vendor(pkg, vendor_slugs)),
                    license_type=license_normalizer.to_enum(pkg.licenses),
                    is_actively_exploited=kev_cache.contains(pkg.cpe, pkg.purl),
                    is_eol=eol_cache.is_eol(pkg.ecosystem, pkg.name, pkg.version),
                )
                lib_by_key[(pkg.name, pkg.version)] = row.id

            # Pass 2 — wire transitive parent edges from Syft's edge list
            for edge in sbom.edges:
                child_id  = lib_by_key.get(edge.child)
                parent_id = lib_by_key.get(edge.parent)
                if child_id and parent_id:
                    db.execute(
                        update(Library)
                        .where(Library.id == child_id)
                        .values(parent_library_id=parent_id, depth=edge.depth)
                    )

            db.commit()
            _close_scan_job(db, job, ScanJobStatus.done)
        except Exception as e:
            _close_scan_job(db, job, ScanJobStatus.failed, str(e))
            raise
```

---

## 4. UI — Vendors / Supply Chain Dashboard

Single page, two zones, stacked.

### 4.1 Zone 1 — Breach-First Triage (above the fold)

Designed for incident-morning reading. Top to bottom:

1. **Active-incident banner** — rendered only when at least one vendor has `breach_status = active_incident`. Red/white contrast, flashes-via-animation, shows vendor name, short incident title, blast radius (asset count · team count), time since disclosure, owning team & Slack channel.
2. **Four tier-1 stat cards** — Tier-1 Vendor Count · Active Breaches · KEV Matches · Unowned Libraries.
3. **Vendor table** — sortable columns: Vendor · Tier · Status · Blast Radius · Teams · KEV count. Default sort: status (active > disclosed > none) then blast radius desc.

### 4.2 Zone 2 — Risk Matrix (below the fold)

Designed for weekly/monthly pattern-scan review. Rows = vendors, columns = risk dimensions (Breach · KEV · EOL · GPL · Assets · Teams). Each cell is a color chip with a count or label. Filter pills above: `All · Tier 1 only · Has KEV · GPL contamination`.

### 4.3 Unmapped Libraries drawer

Slide-out panel accessible from the page header, listing libraries with `vendor_id = NULL`. Inline "Map to…" action writes back to the vendor resolver's EXACT_MAP. Zero-friction learning loop.

---

## 5. API Changes (foundation layer)

New endpoints under `/api/v1`:

- `GET /vendors` — list with filters (`tier`, `breach_status`).
- `GET /vendors/{id}` — detail with aggregated blast radius.
- `PATCH /vendors/{id}` — update criticality, breach_status, notes (admin only).
- `GET /teams` — list.
- `POST /teams`, `PATCH /teams/{id}` — manage teams (admin only).
- `GET /libraries?unmapped=true` — drives the unmapped drawer.
- `POST /libraries/{id}/map-vendor` — admin action; creates an EXACT_MAP row and updates matching libraries.
- `GET /dashboard/supply-chain` — aggregated payload for Zone 1 + Zone 2.

---

## 6. Migrations

Single Alembic revision, ordered:

1. Create `vendors`, `teams`, `vendor_package_mappings`.
2. Add `assets.team_id`.
3. Add `libraries.vendor_id`, `is_eol`, `is_actively_exploited`, `parent_library_id`, `depth`.
4. Alter `libraries.license_type` from VARCHAR(50) to ENUM — data migration normalizes existing values via `license_normalizer.to_enum`, fallback `unknown`.
5. Create indexes.
6. Seed `vendors` and `vendor_package_mappings` from `vendor_map.yaml` — idempotent (insert on slug / insert on `(ecosystem, package_name)`).

---

## 7. Testing

- **Resolver unit tests** — one test per tier, one for cascade order, one for collision logging. Table-driven on `(pkg, expected_slug)`.
- **Enrichment cache tests** — mock Redis, assert `kev_cache.contains` / `eol_cache.is_eol` behaviour given fixture feed data.
- **Worker integration test** — run `run_sca_scan` against a fixture asset whose Syft output is pinned; assert library rows, vendor mapping, transitive edges, KEV flagging.
- **API smoke tests** — each new endpoint; auth guard; admin-only endpoints reject analyst role.
- **Dashboard payload test** — `/dashboard/supply-chain` returns the breach banner when a vendor has `active_incident`.

Integration tests hit a real MySQL (follow the foundation spec's rule — no DB mocking).

---

## 8. Follow-ups (not in this spec)

- `Library.scope` column (runtime / dev / optional) to filter out dev-dep noise.
- Cross-asset transitive sharing if blast-radius queries grow slow (migrate to `library_dependencies` edge table).
- Dashboard ownership column — "show me all Identity-team vendors."
- Breach-status automation — subscribe to HaveIBeenPwned / CISA alert feeds to auto-flip `breach_status` instead of manual admin input.
