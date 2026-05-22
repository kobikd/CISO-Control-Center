# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

CISO Control Center (CCC) — single-tenant SOC platform. Monitors external assets, dependency vulnerabilities, and regulatory cyber intel. Built pillar-by-pillar on a foundation layer; each pillar has a spec + plan in `docs/superpowers/`.

Stack: FastAPI + SQLAlchemy 2 (async) + MySQL 8 + Celery + Redis + React 18 / Vite / TypeScript. Auth via OAuth2 (Google/Microsoft) + HttpOnly session cookie.

## Common commands

### Full stack (Docker Compose)
```bash
docker compose up -d                    # mysql, redis, backend, celery-worker, celery-beat, frontend
docker compose logs -f backend          # tail one service
docker compose exec backend bash        # shell into backend
docker compose down -v                  # nuke volumes (resets MySQL)
```

### Backend (from `backend/`, with `.venv` active)
```bash
.venv/bin/uvicorn app.main:app --reload --port 8000           # API
celery -A workers.celery_app worker -Q scans,intel,recon -l info  # worker (all three queues)
celery -A workers.celery_app beat -l info                         # scheduled tasks

alembic upgrade head                                           # apply migrations
alembic revision --autogenerate -m "msg"                       # create migration
```

### Tests
```bash
# Backend unit tests (SQLite in-memory, no infra needed)
cd backend && PYTHONPATH=. .venv/bin/pytest tests/ -v
.venv/bin/pytest tests/test_vendor_resolver.py::test_name -v   # single test

# Backend integration tests (require MySQL + Redis running)
docker compose exec backend pytest tests/integration/ -v

# Frontend
cd frontend && npm test                 # vitest run (one shot)
npm run test:watch                      # vitest watch
npm run dev                             # vite dev server :5173
npm run build                           # tsc + vite build
```

#### Test auth pattern
Route tests use `conftest.py` fixtures (`db`, `admin_user`, `admin_token`, `client`) — never `DEV_AUTH_BYPASS`. The `client` fixture is an `httpx.AsyncClient` with `ASGITransport` that has `get_db` overridden. Pass auth as `cookies={"session": admin_token}` on each request. All route tests must be `async` and decorated with `@pytest.mark.asyncio`.

### Browser QA seed
`backend/scripts/seed_browser_qa.py` is idempotent and prints a session cookie. See `docs/superpowers/HANDOFF-2026-04-25.md` for the full recipe (it works around the localhost/container DNS gotcha — see "Known dev-env gotcha" below).

## Architecture

### Backend request path
`app/main.py` mounts `auth_router` at `/auth/*` and an `/api/v1` aggregator that includes the per-resource routers in `app/api/v1/` (assets, vulnerabilities, libraries, intel, dashboard, settings, vendors, teams). On startup, `seed_default_vendor_map` idempotently loads `app/scanning/vendor_map.yaml` into the `vendors` + `vendor_package_mappings` tables.

### Auth
HttpOnly cookie named `session` holds an opaque token; the SHA-256 of it is stored in `sessions.token_hash` (see `app/auth/session.py`). `app/auth/middleware.get_current_user` is the dependency every protected route uses; `require_admin` gates admin-only routes. **Dev shortcut:** if `DEV_AUTH_BYPASS=true`, `get_current_user` returns a fake admin without any cookie — for local work only.

### Database / models
- `app/database.py` builds a single module-level async engine from `DATABASE_URL` at import time. **Tests must call `get_settings.cache_clear()` before overriding** `DATABASE_URL`, or they'll hit the cached URL.
- ORM models live in `app/models/` (one file per resource group). `app/models/__init__.py` re-exports every model so Alembic's `target_metadata = Base.metadata` sees them all — **add new models there**, otherwise `alembic revision --autogenerate` will silently miss them.
- `BigIntegerPK` is a `TypeDecorator` (currently duplicated across each model file — known tech debt) that uses `BigInteger` on MySQL but falls back to `Integer` on SQLite so test PKs autoincrement.
- Enums are stored as SQLAlchemy `Enum(...)` columns (e.g. `LicenseType`, `Ecosystem`, `BreachStatus`, `VendorCriticality`).

### Scanning pipeline (Risk Knowledge Graph pillar)
`workers/scans.run_sca_scan` (the Celery task) → `run_sca_scan_async`:
1. `sbom_tool.generate(target)` shells out to **Syft** (installed in the backend Dockerfile from anchore.io) and parses CycloneDX → `SBOMPackage` list + transitive edges.
2. For each package, `vendor_resolver.resolve_vendor` runs a **strict three-tier cascade: exact > prefix > CPE**. First non-empty tier wins; if a later tier disagreed, it logs `resolver_conflict` (silent disagreement is the failure mode — never suppress this).
3. `license_normalizer.to_enum` maps SPDX-ish strings to `LicenseType`. KEV / EOL flags come from Redis caches (`app/scanning/kev_cache.py`, `eol_cache.py`) populated by Celery-beat refresh tasks (`workers/enrichment.py`) — **scans never hit the network for enrichment**.
4. Two-pass persistence: pass 1 upserts `libraries` rows; pass 2 wires `parent_library_id` + `depth` for transitive edges. Transitive deps are flat on `libraries` (no separate edge table) — the spec ruled out a join table.
5. Vendor map is **DB-as-source-of-truth**. `vendor_map.yaml` only seeds on first boot and never overwrites existing rows.

### Frontend
- `src/App.tsx` defines routes under an `<AuthGuard>` that calls `useAuth()` from `src/context/AuthContext.tsx`. Pages: Dashboard, Assets, Vendors, Dependencies, Intel, Settings — all under `src/pages/`. Components in `src/components/`.
- All API calls go through `src/api/client.ts` (axios, `baseURL: '/api/v1'`, `withCredentials: true`). One typed module per resource (`vendors.ts`, `teams.ts`, `supplyChain.ts`, `auth.ts`, `assets.ts`).
- `vite.config.ts` proxies `/api` and `/auth` to `http://localhost:8000` — this only works when vite runs **on the host**, not from inside the frontend container (see gotcha).
- Vitest config uses `jsdom` + `src/test-setup.ts`. Component tests live next to components (`*.test.tsx`).

### Celery workers
Three worker modules, each mapped to a dedicated queue via `task_routes` in `workers/celery_app.py`:
- `workers/scans.py` (`scans` queue) — SCA scan tasks + `check_scan_schedule` beat (every 5 min) + `run_daily_sca` beat (02:00 UTC).
- `workers/intel_tasks.py` (`intel` queue) — `fetch_intel_feeds` beat (every 6h) + `purge_expired_sessions` beat (hourly).
- `workers/web_recon.py` (`recon` queue) — domain fingerprinting tasks; `refresh_all_domains` beat (Mon 03:00 UTC).
- `workers/enrichment.py` (no queue — imports into celery_app directly) — `refresh_kev_feed` (every 6h) + `refresh_eol_data` (every 24h), writes to Redis caches read by `app/scanning/kev_cache.py` / `eol_cache.py`.

## Known dev-env gotcha

`.env` ships with `DATABASE_URL=...@localhost:3306/...` and `REDIS_URL=redis://localhost:...` — these resolve fine on the host but **break inside the docker-compose containers**, where the hostnames are `mysql` and `redis`. The repo ships an untracked `docker-compose.override.yml` that rewrites these for the `backend`, `celery-worker`, and `celery-beat` services. If you blow it away or work in a fresh clone, recreate it per `docs/superpowers/HANDOFF-2026-04-25.md`. The same issue affects `vite.config.ts` proxy from inside the frontend container — run vite on the host for browser QA.

### Web reconnaissance pillar (Domain Recon & Vendor CRUD)

`workers/web_recon.run_web_recon` (queue: `recon`) fetches each domain asset, runs a side-channel TLS handshake (`asyncio.to_thread` + `ssl`), parses HTML with `BeautifulSoup` + `SoupStrainer(['script', 'link'])`, and matches headers / TLS issuer / script-srcs / cookies / link-hrefs against `app/scanning/web_fingerprints.yaml`. Detections persist to `vendor_detections` (unique on `(asset_id, vendor_id, signal_type, signal_value)`); re-running upserts `last_seen_at`. Vendors absent from the DB are auto-created with the YAML's `criticality` and a `breach_notes` marker. Triggered on asset create (domain type), on demand via `POST /assets/{id}/scan`, and weekly via beat (Mon 03:00 UTC). The `recon` queue is separate from `scans` and `intel`; worker command is `-Q scans,intel,recon`.

Vendor admin: `POST /vendors` (admin, slug-validated) and `DELETE /vendors/{id}?force=false` (block-by-default when libraries/detections exist; `force=true` nullifies library FKs + cascade-deletes detections). Frontend: `AddVendorModal` (auto-slug until user edits field), `VendorDeleteDialog` (blast-radius confirm), `AddDomainModal` (URL scheme validated), `AssetDetailDrawer` (grouped detections + raw signal evidence + scan history), `AssetTable` with 5s polling while any scan is pending/running.

## Working conventions

- This repo uses the **superpowers** skill system. Specs live in `docs/superpowers/specs/`, implementation plans in `docs/superpowers/plans/`, and session-end state in `docs/superpowers/HANDOFF-*.md`. Read the latest HANDOFF first when resuming work cold.
- Pillar work follows strict TDD: failing test → run, see fail → implement → run, see pass → commit. One commit per task.
- `.superpowers/` and `.worktrees/` are gitignored; `.env` is gitignored — never commit it.
