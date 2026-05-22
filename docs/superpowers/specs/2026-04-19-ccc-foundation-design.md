# CISO Control Center (CCC) — Foundation Layer Design

**Date:** 2026-04-19  
**Scope:** Foundation layer only. Each functional pillar (Asset Scanning, SCA, Intel Hub, Recommendations) gets its own spec and implementation plan built on top of this foundation.  
**Approach:** Decomposed — foundation first, pillars layered in sequence.

---

## 1. Overview

CISO Control Center is a single-tenant, internal Security Operations Center (SOC) platform. It monitors external-facing assets, manages third-party dependency vulnerabilities, and aggregates regulatory cyber intelligence. The UI follows a Snyk/Vercel aesthetic: dark theme, sidebar-driven, actionable.

This spec covers the **foundation layer**: project structure, database schema, REST API skeleton, background worker infrastructure, OAuth2 authentication, and the React frontend shell.

---

## 2. Tech Stack

| Layer | Choice | Rationale |
|---|---|---|
| Backend API | Python 3.12 + FastAPI | Async, auto OpenAPI docs, Pydantic validation |
| Background workers | Celery + Redis | Battle-tested for long-running scans; Redis doubles as broker and result backend |
| Database | MySQL 8 + SQLAlchemy ORM | Relational schema for asset/vuln/library relationships; Alembic for migrations |
| Frontend | React 18 + Vite + TypeScript | Fast HMR, strong ecosystem, Snyk-like dashboard components |
| Auth | OAuth2 via `authlib` | Google and Microsoft providers; HttpOnly session cookie |
| Containerisation | Docker Compose | MySQL + Redis + backend + Celery worker + frontend dev server |

---

## 3. Project Structure

```
ciso-control-center/
├── backend/
│   ├── app/
│   │   ├── main.py              # FastAPI entrypoint, mounts /api/v1 router
│   │   ├── config.py            # pydantic-settings: reads .env
│   │   ├── database.py          # SQLAlchemy engine, session factory
│   │   ├── auth/
│   │   │   ├── oauth.py         # authlib OAuth2 client (Google + Microsoft)
│   │   │   ├── middleware.py    # Session cookie validation, request.state.user
│   │   │   └── router.py        # /auth/* routes
│   │   ├── api/
│   │   │   └── v1/
│   │   │       ├── __init__.py  # APIRouter aggregator
│   │   │       ├── assets.py
│   │   │       ├── vulnerabilities.py
│   │   │       ├── libraries.py
│   │   │       ├── intel.py
│   │   │       ├── dashboard.py
│   │   │       └── settings.py
│   │   ├── models/              # SQLAlchemy ORM models (one file per table group)
│   │   ├── schemas/             # Pydantic request/response schemas
│   │   └── workers/
│   │       ├── celery_app.py    # Celery factory, beat schedule
│   │       ├── scans.py         # run_vuln_scan, run_sca_scan, run_ssl_check
│   │       └── intel.py         # fetch_intel_feeds, send_notifications
│   ├── alembic/                 # DB migrations
│   ├── requirements.txt
│   └── Dockerfile
├── frontend/
│   ├── src/
│   │   ├── api/                 # Typed axios client, one file per resource
│   │   ├── components/          # Shared UI components
│   │   ├── pages/               # Dashboard, Assets, Dependencies, Intel, Settings
│   │   ├── context/             # AuthContext (current user)
│   │   └── main.tsx
│   ├── vite.config.ts
│   ├── package.json
│   └── Dockerfile
├── docker-compose.yml
├── .env.example
└── .gitignore                   # includes .superpowers/
```

---

## 4. MySQL Schema

### 4.1 `users`
| Column | Type | Notes |
|---|---|---|
| id | BIGINT PK AUTO_INCREMENT | |
| email | VARCHAR(255) UNIQUE NOT NULL | |
| name | VARCHAR(255) | |
| avatar_url | VARCHAR(512) | |
| oauth_provider | ENUM('google','microsoft') | |
| oauth_sub | VARCHAR(255) UNIQUE NOT NULL | Provider's subject identifier |
| role | ENUM('admin','analyst') DEFAULT 'analyst' | First user auto-promoted to admin |
| created_at | TIMESTAMP DEFAULT NOW() | |
| last_login_at | TIMESTAMP | |

### 4.2 `sessions`
| Column | Type | Notes |
|---|---|---|
| id | BIGINT PK AUTO_INCREMENT | |
| user_id | BIGINT FK → users.id | CASCADE DELETE |
| token_hash | VARCHAR(64) UNIQUE NOT NULL | SHA-256 of raw session token |
| expires_at | TIMESTAMP NOT NULL | 24-hour TTL |
| created_at | TIMESTAMP DEFAULT NOW() | |

### 4.3 `assets`
| Column | Type | Notes |
|---|---|---|
| id | BIGINT PK AUTO_INCREMENT | |
| name | VARCHAR(255) NOT NULL | Human-readable label |
| url | VARCHAR(512) | Domain URL |
| ip_range | VARCHAR(255) | CIDR or single IP |
| type | ENUM('domain','ip_range','cidr') | |
| status | ENUM('active','paused','error') DEFAULT 'active' | |
| scan_interval_hours | INT DEFAULT 24 | User-defined scan frequency |
| last_scan_at | TIMESTAMP NULL | |
| next_scan_at | TIMESTAMP NULL | Beat scheduler uses this |
| created_at | TIMESTAMP DEFAULT NOW() | |
| deleted_at | TIMESTAMP NULL | NULL = active; soft delete — asset is hidden from UI but historical data is retained |

### 4.4 `vulnerabilities`
| Column | Type | Notes |
|---|---|---|
| id | BIGINT PK AUTO_INCREMENT | |
| asset_id | BIGINT FK → assets.id | RESTRICT — retained for SOC audit history even when asset is soft-deleted |
| cve_id | VARCHAR(20) NULL | e.g. CVE-2024-1234 |
| title | VARCHAR(512) NOT NULL | |
| description | TEXT | |
| severity | ENUM('critical','high','medium','low','info') | INDEX — heavily filtered in list views |
| cvss_score | DECIMAL(3,1) NULL | |
| status | ENUM('open','fixed','accepted') DEFAULT 'open' | INDEX — 'accepted' = risk-accepted; heavily filtered in list views |
| remediation | TEXT | Actionable fix advice |
| discovered_at | TIMESTAMP DEFAULT NOW() | |
| resolved_at | TIMESTAMP NULL | |

### 4.5 `libraries`
| Column | Type | Notes |
|---|---|---|
| id | BIGINT PK AUTO_INCREMENT | |
| asset_id | BIGINT FK → assets.id | RESTRICT — retained for SOC audit history even when asset is soft-deleted |
| name | VARCHAR(255) NOT NULL | |
| ecosystem | ENUM('npm','pypi','maven','gem') | v1 set; extend ENUM in migration when SCA pillar adds new ecosystems |
| current_version | VARCHAR(50) | |
| latest_version | VARCHAR(50) | |
| license_type | VARCHAR(50) | |
| is_outdated | BOOLEAN DEFAULT FALSE | INDEX — heavily filtered in dependency list views |
| has_vulnerability | BOOLEAN DEFAULT FALSE | Denormalized flag for fast filtering |
| last_checked_at | TIMESTAMP NULL | |

### 4.6 `intel_alerts`
| Column | Type | Notes |
|---|---|---|
| id | BIGINT PK AUTO_INCREMENT | |
| source_name | VARCHAR(100) NOT NULL | e.g. "INCD", "CISA KEV" |
| source_url | VARCHAR(512) | |
| title | VARCHAR(512) NOT NULL | |
| link | VARCHAR(512) | Original article URL; used for deduplication |
| summary | TEXT | |
| category | ENUM('regulation','zero-day','advisory','news') | |
| published_at | TIMESTAMP | |
| ingested_at | TIMESTAMP DEFAULT NOW() | |

### 4.7 `scan_jobs`
| Column | Type | Notes |
|---|---|---|
| id | BIGINT PK AUTO_INCREMENT | |
| asset_id | BIGINT FK → assets.id | CASCADE DELETE |
| celery_task_id | VARCHAR(255) | For Celery result inspection |
| type | ENUM('vuln_scan','sca','ssl_check') | |
| status | ENUM('pending','running','done','failed') | |
| started_at | TIMESTAMP NULL | |
| completed_at | TIMESTAMP NULL | |
| error_message | TEXT NULL | Populated on failure |

---

## 5. REST API

Base path: `/api/v1`. All routes require session cookie authentication except `/auth/*`.

All list endpoints return:
```json
{ "data": [], "total": 0, "page": 1, "per_page": 25 }
```

### Auth — `/auth`
| Method | Path | Description |
|---|---|---|
| GET | /auth/login?provider=google\|microsoft | Redirect to OAuth2 provider |
| GET | /auth/callback | Handle callback, set HttpOnly session cookie |
| POST | /auth/logout | Invalidate session |
| GET | /auth/me | Current user profile |

### Assets — `/assets`
| Method | Path | Description |
|---|---|---|
| GET | /assets | List (filter: status) |
| POST | /assets | Add asset |
| GET | /assets/{id} | Detail + summary stats |
| PATCH | /assets/{id} | Update name, scan_interval, status |
| DELETE | /assets/{id} | Remove + cascade |
| POST | /assets/{id}/scan | Enqueue immediate scan → returns scan_job_id |
| GET | /assets/{id}/scan-jobs | Scan history |

### Vulnerabilities — `/vulnerabilities`
| Method | Path | Description |
|---|---|---|
| GET | /vulnerabilities | List (filter: severity, status, asset_id) |
| GET | /vulnerabilities/{id} | Detail + remediation |
| PATCH | /vulnerabilities/{id} | Update status (open/fixed/accepted) |

### Libraries — `/libraries`
| Method | Path | Description |
|---|---|---|
| GET | /libraries | List (filter: asset_id, is_outdated, has_vulnerability) |
| GET | /libraries/{id} | Detail |

### Intel Hub — `/intel`
| Method | Path | Description |
|---|---|---|
| GET | /intel/alerts | List (filter: category, source, date range) |
| GET | /intel/alerts/{id} | Detail |
| GET | /intel/sources | List configured source adapters |

### Dashboard — `/dashboard`
| Method | Path | Description |
|---|---|---|
| GET | /dashboard/summary | Security score, severity counts, open vs fixed |
| GET | /dashboard/recent-activity | Last 20 events |

### Settings — `/settings`
| Method | Path | Description |
|---|---|---|
| GET | /settings | Current platform settings |
| PATCH | /settings | Update webhook URLs, notification prefs, scan defaults |

---

## 6. Background Worker Architecture

### Queues
- **`scans`** (high priority): vulnerability scans, SCA, SSL checks
- **`intel`** (low priority): feed fetching, webhook notifications

### Tasks
| Task | Queue | Trigger |
|---|---|---|
| `run_vuln_scan(asset_id)` | scans | Manual or Beat scheduler |
| `run_sca_scan(asset_id)` | scans | Manual or Beat (daily) |
| `run_ssl_check(asset_id)` | scans | Manual or Beat |
| `fetch_intel_feeds()` | intel | Beat (every 6 hrs) |
| `send_notifications(vuln_id)` | intel | Post-write signal on critical severity |

### Celery Beat Schedule
| Interval | Task |
|---|---|
| Every 5 min | Query `assets WHERE next_scan_at <= NOW()`, enqueue `run_vuln_scan` |
| Every 6 hrs | `fetch_intel_feeds()` |
| Every 24 hrs | `run_sca_scan` for all active assets |
| Every 1 hr | Purge expired `sessions` rows |

### Scan Job Lifecycle
`pending` → `running` → `done`  
`running` → `failed` (on exception; `error_message` populated)

Frontend polls `GET /assets/{id}/scan-jobs` every 3 seconds while status is pending or running. *(Future optimisation: upgrade to Server-Sent Events (SSE) to reduce API load.)*

---

## 7. Authentication

**Flow:**
1. Browser hits `GET /auth/login?provider=google`
2. FastAPI generates state token, stores in Redis (5 min TTL), redirects to Google
3. Google redirects to `GET /auth/callback?code=…&state=…`
4. FastAPI validates state (CSRF protection), exchanges code for ID token
5. Upsert user row; create `sessions` row with SHA-256 hashed token (24-hr TTL)
6. Set `HttpOnly; Secure; SameSite=Lax` cookie; redirect to `/`
7. React calls `GET /auth/me` on load to hydrate `AuthContext`; 401 → redirect to login

**Session middleware:** On every protected request, reads cookie → hashes → queries `sessions` → attaches user to `request.state.user`.

**RBAC:**
- `admin`: full access including asset management and settings
- `analyst`: read + vulnerability status updates only (cannot add assets or change settings)
- First user to log in is auto-promoted to `admin`

**Libraries:** `authlib`, `httpx`, `redis-py`, stdlib `secrets`, `hashlib`

---

## 8. Frontend Shell

**Stack:** React 18 + Vite + TypeScript + React Router v6 + Axios

**Theme:** Dark — near-black (`#0f172a`) background, indigo (`#6366f1`) accent, status badges (red/amber/green).

**Layout (three-zone):**
1. **Sidebar (200px fixed):** Logo, nav links with badge counters, user avatar + role
2. **List pane (260px fixed):** Searchable entity list with status badges, "Add" CTA at bottom
3. **Detail pane (flex):** Selected entity header, stat tiles, scrollable item list with left-border severity indicators

**Pages:**
- `/` → Dashboard (security score, recent activity)
- `/assets` → Asset list + detail
- `/dependencies` → Library list + detail
- `/intel` → Intel alerts feed
- `/settings` → Platform settings

**Auth guard:** `AuthContext` wraps the app. Unauthenticated users see a login page with Google/Microsoft buttons. Authenticated state is bootstrapped from `GET /auth/me` on app load.

**Scan status updates:** Frontend polls `GET /assets/{id}/scan-jobs` every 3 seconds while a scan is in progress. *(Future optimisation: upgrade to Server-Sent Events (SSE) to reduce API load.)*

---

## 9. Next Sub-Projects (in order)

1. **Asset Scanning Pillar** — port scanning, SSL checks, OWASP checks, Nuclei integration
2. **SCA Pillar** — library detection, CVE/OSV API integration, version comparison
3. **Intel Hub Pillar** — source adapters (RSS/scraper), INCD, CISA KEV feeds
4. **Recommendations Engine** — CVSS-based prioritisation, remediation text generation
5. **Notifications** — Slack/Teams webhook delivery
6. **Export** — PDF/CSV reporting

Each pillar will be specced separately before implementation begins.
