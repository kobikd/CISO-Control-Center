# CCC Risk Knowledge Graph Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Elevate CCC from a developer tool to a CISO-level Risk Knowledge Graph — vendors, internal ownership, transitive dependencies, license/KEV/EOL classification, and a Vendors / Supply Chain dashboard.

**Architecture:** Expand the foundation schema with `vendors`, `teams`, `vendor_package_mappings` tables and new `libraries` columns. Add a three-tier vendor resolver (exact > prefix > CPE) with conflict logging. KEV and EOL data refreshed by Celery beat into Redis caches for O(1) lookups at scan time. `run_sca_scan` wraps Syft for SBOM generation and two-pass-persists libraries so transitive parent edges can be wired. Frontend adds a Vendors / Supply Chain page: Zone 1 breach-first triage above the fold, Zone 2 risk matrix below, plus an Unmapped Libraries drawer that feeds mappings back into the resolver.

**Tech Stack:** Python 3.12, FastAPI, SQLAlchemy 2.x async, Alembic, Celery, Redis, MySQL 8, Syft (external binary), PyYAML, httpx, React 18, Vite, TypeScript, Tailwind CSS, Vitest, pytest-asyncio.

**Spec:** `docs/superpowers/specs/2026-04-21-ccc-risk-knowledge-graph-design.md` (commit `3c3e651`).

---

## File Map

### Backend — new files
| File | Responsibility |
|---|---|
| `backend/app/models/vendor.py` | Vendor + VendorPackageMapping ORM models |
| `backend/app/models/team.py` | Team ORM model |
| `backend/app/schemas/vendor.py` | Vendor Pydantic schemas |
| `backend/app/schemas/team.py` | Team Pydantic schemas |
| `backend/app/schemas/dashboard.py` | SupplyChainDashboard schema |
| `backend/app/scanning/__init__.py` | package marker |
| `backend/app/scanning/license_normalizer.py` | SPDX string → LicenseType enum |
| `backend/app/scanning/vendor_resolver.py` | Three-tier cascade + conflict logging |
| `backend/app/scanning/prefix_rules.py` | Static PREFIX_RULES + CPE_VENDOR_ALIASES |
| `backend/app/scanning/kev_cache.py` | Redis KEV lookup |
| `backend/app/scanning/eol_cache.py` | Redis EOL lookup |
| `backend/app/scanning/sbom_tool.py` | Syft invocation + CycloneDX parse → SBOMPackage[] + edges |
| `backend/app/scanning/vendor_map.yaml` | Seed data for vendors + package mappings |
| `backend/app/scanning/seed.py` | Idempotent YAML → DB bootstrap |
| `backend/app/api/v1/vendors.py` | /vendors list, detail, PATCH, unmapped-libs |
| `backend/app/api/v1/teams.py` | /teams CRUD |
| `backend/workers/enrichment.py` | refresh_kev_feed, refresh_eol_data beat tasks |
| `backend/tests/integration/__init__.py` | package marker |
| `backend/tests/integration/conftest.py` | MySQL + Redis fixtures (real instances) |
| `backend/tests/test_license_normalizer.py` | pure-logic tests |
| `backend/tests/test_vendor_resolver.py` | pure-logic tests |
| `backend/tests/test_prefix_rules.py` | prefix regex sanity |
| `backend/tests/integration/test_seed.py` | YAML → MySQL idempotency |
| `backend/tests/integration/test_kev_cache.py` | Redis KEV cache ops |
| `backend/tests/integration/test_eol_cache.py` | Redis EOL cache ops |
| `backend/tests/integration/test_sca_scan.py` | Worker end-to-end with pinned Syft fixture |
| `backend/tests/integration/test_vendors_api.py` | /vendors endpoints |
| `backend/tests/integration/test_teams_api.py` | /teams endpoints |
| `backend/tests/integration/test_supply_chain_dashboard.py` | /dashboard/supply-chain |
| `backend/tests/fixtures/syft_output.json` | Pinned CycloneDX JSON used by worker tests |

### Backend — modified files
| File | What changes |
|---|---|
| `backend/app/models/asset.py` | add `team_id` FK column on `Asset` |
| `backend/app/models/library.py` | add `vendor_id`, `is_eol`, `is_actively_exploited`, `parent_library_id`, `depth`; change `license_type` to `LicenseType` enum |
| `backend/app/schemas/library.py` | new fields + `LicenseType` in responses |
| `backend/app/api/v1/libraries.py` | `unmapped=true` filter; new `POST /{id}/map-vendor` |
| `backend/app/api/v1/dashboard.py` | new `GET /dashboard/supply-chain` |
| `backend/app/main.py` | mount `/vendors` and `/teams` routers |
| `backend/workers/celery_app.py` | add KEV + EOL refresh tasks to beat schedule |
| `backend/workers/scans.py` | implement `run_sca_scan` |
| `backend/requirements.txt` | add `pyyaml` |
| `backend/alembic/versions/<new>_risk_knowledge_graph.py` | new revision file |
| `backend/tests/conftest.py` | register Library ENUM override for sqlite fallback |

### Frontend — new files
| File | Responsibility |
|---|---|
| `frontend/src/api/vendors.ts` | listVendors, getVendor, patchVendor, listUnmappedLibraries, mapLibraryVendor |
| `frontend/src/api/teams.ts` | listTeams, createTeam, patchTeam |
| `frontend/src/api/supplyChain.ts` | getSupplyChainDashboard |
| `frontend/src/pages/Vendors.tsx` | Vendors page shell + Zone 1 + Zone 2 + drawer |
| `frontend/src/components/vendors/IncidentBanner.tsx` | active-incident banner |
| `frontend/src/components/vendors/TierStatCards.tsx` | 4 stat cards |
| `frontend/src/components/vendors/VendorTable.tsx` | sortable table (Zone 1 body) |
| `frontend/src/components/vendors/RiskMatrix.tsx` | heatmap (Zone 2) |
| `frontend/src/components/vendors/UnmappedDrawer.tsx` | slide-out panel |
| `frontend/src/components/vendors/VendorChip.tsx` | status/tier/flag chips |
| `frontend/src/components/vendors/VendorTable.test.tsx` | Vitest unit test |
| `frontend/src/components/vendors/RiskMatrix.test.tsx` | Vitest unit test |

### Frontend — modified files
| File | What changes |
|---|---|
| `frontend/src/App.tsx` | add `/vendors` route |
| `frontend/src/components/Sidebar.tsx` | add "Vendors" nav item |

### Root
| File | What changes |
|---|---|
| `docker-compose.yml` | add `syft` binary to backend/celery-worker image |
| `backend/Dockerfile` | install Syft from release tarball |

---

## Testing Strategy

- **Pure-logic tests** (`backend/tests/test_*.py`): no DB, no Redis, no network. Table-driven on pure functions.
- **Integration tests** (`backend/tests/integration/test_*.py`): real MySQL and real Redis via docker-compose services, per the foundation rule. A `mysql_db` fixture spins schema via Alembic head per function; a `redis_client` fixture flushes keys per function.
- **Frontend unit tests** (`*.test.tsx`): Vitest + Testing Library, MSW for API mocks.
- **Each task owns its own test file.** No shared test file modifications across tasks.

### Running tests

```bash
# Pure-logic backend tests (fast, in-memory)
docker compose exec backend pytest tests/ -k "not integration" -v

# Integration tests (require MySQL + Redis services up)
docker compose up -d mysql redis
docker compose exec backend pytest tests/integration/ -v

# Frontend
docker compose exec frontend npm test
```

---

## Phase 1 — Dependencies & Test Infrastructure

### Task 1: Add pyyaml to backend requirements

**Files:**
- Modify: `backend/requirements.txt`

- [ ] **Step 1: Append pyyaml line**

Append to `backend/requirements.txt`:

```
pyyaml>=6.0
```

- [ ] **Step 2: Rebuild backend container to pull new dep**

Run: `docker compose build backend celery-worker celery-beat`
Expected: builds complete without error.

- [ ] **Step 3: Commit**

```bash
git add backend/requirements.txt
git commit -m "deps: add pyyaml for vendor_map seed"
```

---

### Task 2: Install Syft in the backend image

**Files:**
- Modify: `backend/Dockerfile`

- [ ] **Step 1: Add Syft install to Dockerfile**

Append before the final `CMD` / `ENTRYPOINT` line (or after the apt install block) in `backend/Dockerfile`:

```dockerfile
# Install Syft for SBOM generation
RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/* \
 && curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin v1.14.0
```

- [ ] **Step 2: Rebuild backend and celery images**

Run: `docker compose build backend celery-worker`
Expected: build succeeds.

- [ ] **Step 3: Smoke-test Syft inside the container**

Run: `docker compose run --rm backend syft --version`
Expected: prints `syft 1.14.0` (or similar).

- [ ] **Step 4: Commit**

```bash
git add backend/Dockerfile
git commit -m "deps: install Syft v1.14.0 in backend image"
```

---

### Task 3: Create MySQL integration-test fixture

**Files:**
- Create: `backend/tests/integration/__init__.py`
- Create: `backend/tests/integration/conftest.py`

- [ ] **Step 1: Create package marker**

Write empty file `backend/tests/integration/__init__.py`.

- [ ] **Step 2: Write the MySQL fixture**

Write `backend/tests/integration/conftest.py`:

```python
import os
import pytest
import pytest_asyncio
from httpx import AsyncClient, ASGITransport
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker
from alembic.config import Config
from alembic import command
from datetime import datetime, timedelta
import redis.asyncio as aioredis

from app.database import Base, get_db
from app.models.user import User, OAuthProvider, UserRole, Session as UserSession
from app.auth.session import hash_token

# Dedicated test database on the same MySQL instance.
TEST_DB_URL = os.getenv(
    "TEST_DATABASE_URL",
    "mysql+asyncmy://ccc:ccc@mysql:3306/ccc_test",
)
REDIS_URL = os.getenv("TEST_REDIS_URL", "redis://redis:6379/1")


@pytest_asyncio.fixture
async def mysql_engine():
    # Sync engine for DDL — create_all against a clean DB.
    from sqlalchemy.ext.asyncio import create_async_engine as _create
    root_url = TEST_DB_URL.rsplit("/", 1)[0] + "/mysql"
    admin_engine = _create(root_url)
    async with admin_engine.begin() as conn:
        await conn.exec_driver_sql("DROP DATABASE IF EXISTS ccc_test")
        await conn.exec_driver_sql("CREATE DATABASE ccc_test")
    await admin_engine.dispose()

    engine = _create(TEST_DB_URL)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield engine
    await engine.dispose()


@pytest_asyncio.fixture
async def mysql_db(mysql_engine):
    factory = async_sessionmaker(mysql_engine, expire_on_commit=False)
    async with factory() as session:
        yield session


@pytest_asyncio.fixture
async def redis_client():
    client = aioredis.from_url(REDIS_URL, decode_responses=True)
    await client.flushdb()
    yield client
    await client.flushdb()
    await client.aclose()


@pytest_asyncio.fixture
async def admin_user(mysql_db):
    user = User(
        email="admin-int@test.com",
        name="Admin",
        oauth_provider=OAuthProvider.google,
        oauth_sub="google-sub-int-1",
        role=UserRole.admin,
    )
    mysql_db.add(user)
    await mysql_db.commit()
    await mysql_db.refresh(user)
    return user


@pytest_asyncio.fixture
async def admin_token(mysql_db, admin_user):
    token = "int-test-token-abcdef1234567890abcdef1234567890abcdef1234567890ab"
    session = UserSession(
        user_id=admin_user.id,
        token_hash=hash_token(token),
        expires_at=datetime.utcnow() + timedelta(hours=24),
    )
    mysql_db.add(session)
    await mysql_db.commit()
    return token


@pytest_asyncio.fixture
async def client(mysql_db):
    from app.main import app

    async def override_db():
        yield mysql_db

    app.dependency_overrides[get_db] = override_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c
    app.dependency_overrides.clear()
```

- [ ] **Step 3: Ensure a smoke test exists**

Write `backend/tests/integration/test_smoke.py`:

```python
import pytest


@pytest.mark.asyncio
async def test_mysql_fixture_spins_up(mysql_db):
    result = await mysql_db.execute(__import__("sqlalchemy").text("SELECT 1"))
    assert result.scalar() == 1


@pytest.mark.asyncio
async def test_redis_fixture_flushes(redis_client):
    await redis_client.set("k", "v")
    assert await redis_client.get("k") == "v"
```

- [ ] **Step 4: Run the smoke tests**

Run: `docker compose exec backend pytest tests/integration/test_smoke.py -v`
Expected: both tests pass.

- [ ] **Step 5: Commit**

```bash
git add backend/tests/integration/__init__.py backend/tests/integration/conftest.py backend/tests/integration/test_smoke.py
git commit -m "test: add MySQL + Redis integration fixtures"
```

---

## Phase 2 — Models

### Task 4: Vendor model

**Files:**
- Create: `backend/app/models/vendor.py`
- Test: `backend/tests/integration/test_vendor_model.py`

- [ ] **Step 1: Write failing test**

Write `backend/tests/integration/test_vendor_model.py`:

```python
import pytest
from app.models.vendor import Vendor, VendorCriticality, BreachStatus


@pytest.mark.asyncio
async def test_create_vendor(mysql_db):
    v = Vendor(
        name="Okta",
        slug="okta",
        website="https://okta.com",
        criticality=VendorCriticality.tier_1,
        breach_status=BreachStatus.active_incident,
        breach_notes="session token exfiltration",
    )
    mysql_db.add(v)
    await mysql_db.commit()
    await mysql_db.refresh(v)
    assert v.id is not None
    assert v.criticality == VendorCriticality.tier_1
    assert v.breach_status == BreachStatus.active_incident


@pytest.mark.asyncio
async def test_vendor_slug_unique(mysql_db):
    mysql_db.add(Vendor(name="AWS", slug="aws", criticality=VendorCriticality.tier_1))
    await mysql_db.commit()
    mysql_db.add(Vendor(name="AWS duplicate", slug="aws", criticality=VendorCriticality.tier_2))
    with pytest.raises(Exception):
        await mysql_db.commit()
```

- [ ] **Step 2: Run to verify it fails**

Run: `docker compose exec backend pytest tests/integration/test_vendor_model.py -v`
Expected: FAIL (`ModuleNotFoundError: No module named 'app.models.vendor'`).

- [ ] **Step 3: Implement the model**

Write `backend/app/models/vendor.py`:

```python
import enum
from datetime import datetime
from sqlalchemy import BigInteger, Integer, String, Enum, TIMESTAMP, Text, ForeignKey, Index, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import TypeDecorator
from app.database import Base


class BigIntegerPK(TypeDecorator):
    impl = BigInteger
    cache_ok = True

    def load_dialect_impl(self, dialect):
        if dialect.name == "sqlite":
            return dialect.type_descriptor(Integer())
        return dialect.type_descriptor(BigInteger())


class VendorCriticality(str, enum.Enum):
    tier_1 = "tier_1"
    tier_2 = "tier_2"
    tier_3 = "tier_3"


class BreachStatus(str, enum.Enum):
    none = "none"
    disclosed = "disclosed"
    active_incident = "active_incident"


class Vendor(Base):
    __tablename__ = "vendors"
    __table_args__ = (
        Index("ix_vendors_breach_status", "breach_status"),
    )

    id: Mapped[int] = mapped_column(BigIntegerPK, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    slug: Mapped[str] = mapped_column(String(100), unique=True, nullable=False)
    website: Mapped[str | None] = mapped_column(String(512))
    criticality: Mapped[VendorCriticality] = mapped_column(
        Enum(VendorCriticality), default=VendorCriticality.tier_3, nullable=False
    )
    breach_status: Mapped[BreachStatus] = mapped_column(
        Enum(BreachStatus), default=BreachStatus.none, nullable=False
    )
    breach_disclosed_at: Mapped[datetime | None] = mapped_column(TIMESTAMP, nullable=True)
    breach_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(TIMESTAMP, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        TIMESTAMP, default=datetime.utcnow, onupdate=datetime.utcnow
    )


class VendorPackageMapping(Base):
    __tablename__ = "vendor_package_mappings"
    __table_args__ = (
        UniqueConstraint("ecosystem", "package_name", name="uq_vpm_eco_pkg"),
        Index("ix_vpm_vendor", "vendor_id"),
    )

    id: Mapped[int] = mapped_column(BigIntegerPK, primary_key=True, autoincrement=True)
    ecosystem: Mapped[str] = mapped_column(String(20), nullable=False)
    package_name: Mapped[str] = mapped_column(String(255), nullable=False)
    vendor_id: Mapped[int] = mapped_column(
        BigIntegerPK, ForeignKey("vendors.id", ondelete="CASCADE"), nullable=False
    )
    created_by_user_id: Mapped[int | None] = mapped_column(
        BigIntegerPK, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(TIMESTAMP, default=datetime.utcnow)
```

- [ ] **Step 4: Register in models `__init__`**

Append to `backend/app/models/__init__.py`:

```python
from app.models.vendor import Vendor, VendorCriticality, BreachStatus, VendorPackageMapping  # noqa: F401
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `docker compose exec backend pytest tests/integration/test_vendor_model.py -v`
Expected: both tests pass.

- [ ] **Step 6: Commit**

```bash
git add backend/app/models/vendor.py backend/app/models/__init__.py backend/tests/integration/test_vendor_model.py
git commit -m "models: add Vendor + VendorPackageMapping"
```

---

### Task 5: Team model + asset.team_id

**Files:**
- Create: `backend/app/models/team.py`
- Modify: `backend/app/models/asset.py`
- Test: `backend/tests/integration/test_team_model.py`

- [ ] **Step 1: Write failing test**

Write `backend/tests/integration/test_team_model.py`:

```python
import pytest
from app.models.team import Team
from app.models.asset import Asset, AssetType


@pytest.mark.asyncio
async def test_create_team(mysql_db):
    t = Team(
        name="Identity",
        slug="identity",
        slack_channel="#sec-identity",
        jira_project_key="IDP",
        contact_email="identity@example.com",
    )
    mysql_db.add(t)
    await mysql_db.commit()
    await mysql_db.refresh(t)
    assert t.id is not None


@pytest.mark.asyncio
async def test_asset_with_team(mysql_db):
    t = Team(name="Payments", slug="payments")
    mysql_db.add(t)
    await mysql_db.commit()
    await mysql_db.refresh(t)
    a = Asset(name="checkout.example.com", type=AssetType.domain, team_id=t.id)
    mysql_db.add(a)
    await mysql_db.commit()
    await mysql_db.refresh(a)
    assert a.team_id == t.id
```

- [ ] **Step 2: Run to verify it fails**

Run: `docker compose exec backend pytest tests/integration/test_team_model.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement the Team model**

Write `backend/app/models/team.py`:

```python
from datetime import datetime
from sqlalchemy import BigInteger, Integer, String, TIMESTAMP
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import TypeDecorator
from app.database import Base


class BigIntegerPK(TypeDecorator):
    impl = BigInteger
    cache_ok = True

    def load_dialect_impl(self, dialect):
        if dialect.name == "sqlite":
            return dialect.type_descriptor(Integer())
        return dialect.type_descriptor(BigInteger())


class Team(Base):
    __tablename__ = "teams"

    id: Mapped[int] = mapped_column(BigIntegerPK, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    slug: Mapped[str] = mapped_column(String(100), unique=True, nullable=False)
    slack_channel: Mapped[str | None] = mapped_column(String(100), nullable=True)
    jira_project_key: Mapped[str | None] = mapped_column(String(50), nullable=True)
    contact_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(TIMESTAMP, default=datetime.utcnow)
```

- [ ] **Step 4: Add `team_id` column to Asset**

In `backend/app/models/asset.py`, inside the `Asset` class after the existing `deleted_at` column, add:

```python
    team_id: Mapped[int | None] = mapped_column(
        BigIntegerPK, ForeignKey("teams.id", ondelete="SET NULL"), nullable=True
    )
```

- [ ] **Step 5: Register in models `__init__`**

Append to `backend/app/models/__init__.py`:

```python
from app.models.team import Team  # noqa: F401
```

- [ ] **Step 6: Run tests**

Run: `docker compose exec backend pytest tests/integration/test_team_model.py -v`
Expected: both tests pass.

- [ ] **Step 7: Commit**

```bash
git add backend/app/models/team.py backend/app/models/asset.py backend/app/models/__init__.py backend/tests/integration/test_team_model.py
git commit -m "models: add Team + asset.team_id FK"
```

---

### Task 6: Expand Library model

**Files:**
- Modify: `backend/app/models/library.py`
- Test: `backend/tests/integration/test_library_model.py`

- [ ] **Step 1: Write failing test**

Write `backend/tests/integration/test_library_model.py`:

```python
import pytest
from app.models.library import Library, Ecosystem, LicenseType
from app.models.asset import Asset, AssetType
from app.models.vendor import Vendor, VendorCriticality


@pytest.mark.asyncio
async def test_library_vendor_and_flags(mysql_db):
    v = Vendor(name="AWS", slug="aws", criticality=VendorCriticality.tier_1)
    a = Asset(name="api.example.com", type=AssetType.domain)
    mysql_db.add_all([v, a])
    await mysql_db.commit()
    await mysql_db.refresh(v)
    await mysql_db.refresh(a)

    lib = Library(
        asset_id=a.id,
        name="boto3",
        ecosystem=Ecosystem.pypi,
        current_version="1.34.0",
        license_type=LicenseType.apache_2_0,
        vendor_id=v.id,
        is_eol=False,
        is_actively_exploited=True,
    )
    mysql_db.add(lib)
    await mysql_db.commit()
    await mysql_db.refresh(lib)
    assert lib.vendor_id == v.id
    assert lib.license_type == LicenseType.apache_2_0
    assert lib.is_actively_exploited is True
    assert lib.depth == 0
    assert lib.parent_library_id is None


@pytest.mark.asyncio
async def test_library_parent_edge(mysql_db):
    a = Asset(name="api.example.com", type=AssetType.domain)
    mysql_db.add(a)
    await mysql_db.commit()
    await mysql_db.refresh(a)

    parent = Library(asset_id=a.id, name="fastapi", ecosystem=Ecosystem.pypi,
                     current_version="0.111.0", license_type=LicenseType.mit, depth=0)
    mysql_db.add(parent)
    await mysql_db.commit()
    await mysql_db.refresh(parent)

    child = Library(asset_id=a.id, name="starlette", ecosystem=Ecosystem.pypi,
                    current_version="0.37.2", license_type=LicenseType.bsd_3_clause,
                    parent_library_id=parent.id, depth=1)
    mysql_db.add(child)
    await mysql_db.commit()
    await mysql_db.refresh(child)
    assert child.parent_library_id == parent.id
    assert child.depth == 1
```

- [ ] **Step 2: Run to verify failure**

Run: `docker compose exec backend pytest tests/integration/test_library_model.py -v`
Expected: FAIL (`LicenseType`, `vendor_id` not found).

- [ ] **Step 3: Replace `backend/app/models/library.py` with the expanded version**

Overwrite `backend/app/models/library.py`:

```python
import enum
from datetime import datetime
from sqlalchemy import BigInteger, Integer, String, Enum, TIMESTAMP, Boolean, ForeignKey, Index, SmallInteger
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import TypeDecorator
from app.database import Base


class BigIntegerPK(TypeDecorator):
    impl = BigInteger
    cache_ok = True

    def load_dialect_impl(self, dialect):
        if dialect.name == "sqlite":
            return dialect.type_descriptor(Integer())
        return dialect.type_descriptor(BigInteger())


class Ecosystem(str, enum.Enum):
    npm = "npm"
    pypi = "pypi"
    maven = "maven"
    gem = "gem"


class LicenseType(str, enum.Enum):
    mit = "mit"
    apache_2_0 = "apache_2_0"
    bsd_3_clause = "bsd_3_clause"
    bsd_2_clause = "bsd_2_clause"
    isc = "isc"
    gpl_2 = "gpl_2"
    gpl_3 = "gpl_3"
    lgpl = "lgpl"
    agpl = "agpl"
    mpl_2_0 = "mpl_2_0"
    unlicense = "unlicense"
    proprietary = "proprietary"
    unknown = "unknown"


class Library(Base):
    __tablename__ = "libraries"
    __table_args__ = (
        Index("ix_lib_is_outdated", "is_outdated"),
        Index("ix_lib_vendor", "vendor_id"),
        Index("ix_lib_parent", "parent_library_id"),
        Index("ix_lib_is_kev", "is_actively_exploited"),
        Index("ix_lib_is_eol", "is_eol"),
    )

    id: Mapped[int] = mapped_column(BigIntegerPK, primary_key=True, autoincrement=True)
    asset_id: Mapped[int] = mapped_column(
        BigIntegerPK, ForeignKey("assets.id", ondelete="RESTRICT"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    ecosystem: Mapped[Ecosystem] = mapped_column(Enum(Ecosystem), nullable=False)
    current_version: Mapped[str | None] = mapped_column(String(50))
    latest_version: Mapped[str | None] = mapped_column(String(50))
    license_type: Mapped[LicenseType] = mapped_column(
        Enum(LicenseType), default=LicenseType.unknown, nullable=False
    )
    is_outdated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    has_vulnerability: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_eol: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_actively_exploited: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    vendor_id: Mapped[int | None] = mapped_column(
        BigIntegerPK, ForeignKey("vendors.id", ondelete="SET NULL"), nullable=True
    )
    parent_library_id: Mapped[int | None] = mapped_column(
        BigIntegerPK, ForeignKey("libraries.id", ondelete="CASCADE"), nullable=True
    )
    depth: Mapped[int] = mapped_column(SmallInteger, default=0, nullable=False)
    last_checked_at: Mapped[datetime | None] = mapped_column(TIMESTAMP, nullable=True)
```

- [ ] **Step 4: Run tests**

Run: `docker compose exec backend pytest tests/integration/test_library_model.py -v`
Expected: both tests pass.

- [ ] **Step 5: Commit**

```bash
git add backend/app/models/library.py backend/tests/integration/test_library_model.py
git commit -m "models: expand Library with vendor, license enum, eol, kev, parent edge"
```

---

## Phase 3 — Alembic Migration

### Task 7: Write the Alembic revision

**Files:**
- Create: `backend/alembic/versions/<autogenerated>_risk_knowledge_graph.py`

- [ ] **Step 1: Generate the revision skeleton**

Run: `docker compose exec backend alembic revision -m "risk knowledge graph"`
Expected: new file created under `backend/alembic/versions/`.

- [ ] **Step 2: Capture the filename**

Run: `ls backend/alembic/versions/ | grep risk_knowledge_graph`
Note the filename (call it `<REV>.py` below).

- [ ] **Step 3: Fill in upgrade()**

Replace the body of `upgrade()` in the new revision file with:

```python
def upgrade() -> None:
    # teams
    op.create_table(
        "teams",
        sa.Column("id", sa.BigInteger(), autoincrement=True, primary_key=True, nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("slug", sa.String(length=100), nullable=False),
        sa.Column("slack_channel", sa.String(length=100), nullable=True),
        sa.Column("jira_project_key", sa.String(length=50), nullable=True),
        sa.Column("contact_email", sa.String(length=255), nullable=True),
        sa.Column("created_at", sa.TIMESTAMP(), nullable=False),
        sa.UniqueConstraint("name"),
        sa.UniqueConstraint("slug"),
    )

    # vendors
    op.create_table(
        "vendors",
        sa.Column("id", sa.BigInteger(), autoincrement=True, primary_key=True, nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("slug", sa.String(length=100), nullable=False),
        sa.Column("website", sa.String(length=512), nullable=True),
        sa.Column(
            "criticality",
            sa.Enum("tier_1", "tier_2", "tier_3", name="vendorcriticality"),
            nullable=False,
        ),
        sa.Column(
            "breach_status",
            sa.Enum("none", "disclosed", "active_incident", name="breachstatus"),
            nullable=False,
        ),
        sa.Column("breach_disclosed_at", sa.TIMESTAMP(), nullable=True),
        sa.Column("breach_notes", sa.Text(), nullable=True),
        sa.Column("created_at", sa.TIMESTAMP(), nullable=False),
        sa.Column("updated_at", sa.TIMESTAMP(), nullable=False),
        sa.UniqueConstraint("name"),
        sa.UniqueConstraint("slug"),
    )
    op.create_index("ix_vendors_breach_status", "vendors", ["breach_status"])

    # vendor_package_mappings
    op.create_table(
        "vendor_package_mappings",
        sa.Column("id", sa.BigInteger(), autoincrement=True, primary_key=True, nullable=False),
        sa.Column("ecosystem", sa.String(length=20), nullable=False),
        sa.Column("package_name", sa.String(length=255), nullable=False),
        sa.Column("vendor_id", sa.BigInteger(), nullable=False),
        sa.Column("created_by_user_id", sa.BigInteger(), nullable=True),
        sa.Column("created_at", sa.TIMESTAMP(), nullable=False),
        sa.ForeignKeyConstraint(["vendor_id"], ["vendors.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.UniqueConstraint("ecosystem", "package_name", name="uq_vpm_eco_pkg"),
    )
    op.create_index("ix_vpm_vendor", "vendor_package_mappings", ["vendor_id"])

    # assets.team_id
    op.add_column("assets", sa.Column("team_id", sa.BigInteger(), nullable=True))
    op.create_foreign_key(
        "fk_assets_team", "assets", "teams", ["team_id"], ["id"], ondelete="SET NULL"
    )

    # libraries — new columns
    op.add_column("libraries", sa.Column("vendor_id", sa.BigInteger(), nullable=True))
    op.create_foreign_key(
        "fk_libraries_vendor", "libraries", "vendors", ["vendor_id"], ["id"], ondelete="SET NULL"
    )
    op.create_index("ix_lib_vendor", "libraries", ["vendor_id"])

    op.add_column("libraries", sa.Column("is_eol", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.create_index("ix_lib_is_eol", "libraries", ["is_eol"])

    op.add_column("libraries", sa.Column("is_actively_exploited", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.create_index("ix_lib_is_kev", "libraries", ["is_actively_exploited"])

    op.add_column("libraries", sa.Column("parent_library_id", sa.BigInteger(), nullable=True))
    op.create_foreign_key(
        "fk_libraries_parent", "libraries", "libraries",
        ["parent_library_id"], ["id"], ondelete="CASCADE"
    )
    op.create_index("ix_lib_parent", "libraries", ["parent_library_id"])

    op.add_column("libraries", sa.Column("depth", sa.SmallInteger(), nullable=False, server_default="0"))

    # license_type VARCHAR(50) -> ENUM
    license_enum = sa.Enum(
        "mit", "apache_2_0", "bsd_3_clause", "bsd_2_clause", "isc",
        "gpl_2", "gpl_3", "lgpl", "agpl", "mpl_2_0",
        "unlicense", "proprietary", "unknown",
        name="licensetype",
    )
    license_enum.create(op.get_bind(), checkfirst=True)

    op.execute(
        """
        UPDATE libraries SET license_type = CASE
            WHEN LOWER(license_type) IN ('mit', 'mit license') THEN 'mit'
            WHEN LOWER(license_type) IN ('apache-2.0', 'apache 2.0', 'apache license 2.0') THEN 'apache_2_0'
            WHEN LOWER(license_type) IN ('bsd-3-clause', 'bsd 3-clause') THEN 'bsd_3_clause'
            WHEN LOWER(license_type) IN ('bsd-2-clause', 'bsd 2-clause') THEN 'bsd_2_clause'
            WHEN LOWER(license_type) = 'isc' THEN 'isc'
            WHEN LOWER(license_type) IN ('gpl-2.0', 'gpl 2.0', 'gplv2') THEN 'gpl_2'
            WHEN LOWER(license_type) IN ('gpl-3.0', 'gpl 3.0', 'gplv3') THEN 'gpl_3'
            WHEN LOWER(license_type) LIKE 'lgpl%' THEN 'lgpl'
            WHEN LOWER(license_type) LIKE 'agpl%' THEN 'agpl'
            WHEN LOWER(license_type) IN ('mpl-2.0', 'mpl 2.0') THEN 'mpl_2_0'
            WHEN LOWER(license_type) = 'unlicense' THEN 'unlicense'
            WHEN LOWER(license_type) = 'proprietary' THEN 'proprietary'
            ELSE 'unknown'
        END
        """
    )
    op.alter_column(
        "libraries",
        "license_type",
        existing_type=sa.String(length=50),
        type_=license_enum,
        existing_nullable=True,
        nullable=False,
        server_default="unknown",
    )
```

- [ ] **Step 4: Fill in downgrade()**

Replace `downgrade()` body in the same file:

```python
def downgrade() -> None:
    op.alter_column(
        "libraries", "license_type",
        type_=sa.String(length=50),
        existing_type=sa.Enum(name="licensetype"),
        nullable=True,
        server_default=None,
    )
    sa.Enum(name="licensetype").drop(op.get_bind(), checkfirst=True)

    op.drop_column("libraries", "depth")
    op.drop_constraint("fk_libraries_parent", "libraries", type_="foreignkey")
    op.drop_index("ix_lib_parent", table_name="libraries")
    op.drop_column("libraries", "parent_library_id")
    op.drop_index("ix_lib_is_kev", table_name="libraries")
    op.drop_column("libraries", "is_actively_exploited")
    op.drop_index("ix_lib_is_eol", table_name="libraries")
    op.drop_column("libraries", "is_eol")
    op.drop_index("ix_lib_vendor", table_name="libraries")
    op.drop_constraint("fk_libraries_vendor", "libraries", type_="foreignkey")
    op.drop_column("libraries", "vendor_id")

    op.drop_constraint("fk_assets_team", "assets", type_="foreignkey")
    op.drop_column("assets", "team_id")

    op.drop_index("ix_vpm_vendor", table_name="vendor_package_mappings")
    op.drop_table("vendor_package_mappings")

    op.drop_index("ix_vendors_breach_status", table_name="vendors")
    op.drop_table("vendors")

    op.drop_table("teams")
```

- [ ] **Step 5: Add imports at top of the revision**

At top of the same file, ensure imports are:

```python
from alembic import op
import sqlalchemy as sa
```

- [ ] **Step 6: Run the migration against the dev DB**

Run: `docker compose exec backend alembic upgrade head`
Expected: `INFO  [alembic.runtime.migration] Running upgrade ... -> <REV>, risk knowledge graph`.

- [ ] **Step 7: Round-trip downgrade/upgrade**

Run:
```
docker compose exec backend alembic downgrade -1
docker compose exec backend alembic upgrade head
```
Expected: both commands succeed without error.

- [ ] **Step 8: Commit**

```bash
git add backend/alembic/versions/<REV>_risk_knowledge_graph.py
git commit -m "migration: risk knowledge graph — vendors, teams, library fields"
```

---

## Phase 4 — Pydantic Schemas

### Task 8: Vendor schemas

**Files:**
- Create: `backend/app/schemas/vendor.py`

- [ ] **Step 1: Write failing test**

Write `backend/tests/test_vendor_schemas.py`:

```python
from app.schemas.vendor import VendorOut, VendorPatch
from app.models.vendor import VendorCriticality, BreachStatus


def test_vendor_out_serializes():
    v = VendorOut(
        id=1, name="Okta", slug="okta", website=None,
        criticality=VendorCriticality.tier_1,
        breach_status=BreachStatus.active_incident,
        breach_disclosed_at=None, breach_notes="leak",
    )
    d = v.model_dump()
    assert d["breach_status"] == "active_incident"
    assert d["criticality"] == "tier_1"


def test_vendor_patch_optional_fields():
    p = VendorPatch(breach_status=BreachStatus.none)
    assert p.model_dump(exclude_unset=True) == {"breach_status": "none"}
```

- [ ] **Step 2: Run to verify failure**

Run: `docker compose exec backend pytest tests/test_vendor_schemas.py -v`
Expected: FAIL (`ModuleNotFoundError`).

- [ ] **Step 3: Implement**

Write `backend/app/schemas/vendor.py`:

```python
from datetime import datetime
from pydantic import BaseModel
from app.models.vendor import VendorCriticality, BreachStatus


class VendorOut(BaseModel):
    id: int
    name: str
    slug: str
    website: str | None
    criticality: VendorCriticality
    breach_status: BreachStatus
    breach_disclosed_at: datetime | None
    breach_notes: str | None

    model_config = {"from_attributes": True}


class VendorDetail(VendorOut):
    blast_radius_assets: int
    blast_radius_teams: int
    kev_matches: int


class VendorPatch(BaseModel):
    criticality: VendorCriticality | None = None
    breach_status: BreachStatus | None = None
    breach_notes: str | None = None
    website: str | None = None


class PaginatedVendors(BaseModel):
    data: list[VendorOut]
    total: int
    page: int
    per_page: int
```

- [ ] **Step 4: Run tests**

Run: `docker compose exec backend pytest tests/test_vendor_schemas.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/app/schemas/vendor.py backend/tests/test_vendor_schemas.py
git commit -m "schemas: vendor schemas"
```

---

### Task 9: Team schemas

**Files:**
- Create: `backend/app/schemas/team.py`

- [ ] **Step 1: Write failing test**

Write `backend/tests/test_team_schemas.py`:

```python
from app.schemas.team import TeamOut, TeamCreate, TeamPatch


def test_team_out():
    t = TeamOut(id=1, name="Identity", slug="identity",
                slack_channel="#sec-id", jira_project_key="IDP",
                contact_email="id@example.com")
    assert t.model_dump()["slug"] == "identity"


def test_team_create_requires_name_slug():
    TeamCreate(name="Payments", slug="payments")
```

- [ ] **Step 2: Run to verify failure**

Run: `docker compose exec backend pytest tests/test_team_schemas.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement**

Write `backend/app/schemas/team.py`:

```python
from pydantic import BaseModel


class TeamOut(BaseModel):
    id: int
    name: str
    slug: str
    slack_channel: str | None
    jira_project_key: str | None
    contact_email: str | None

    model_config = {"from_attributes": True}


class TeamCreate(BaseModel):
    name: str
    slug: str
    slack_channel: str | None = None
    jira_project_key: str | None = None
    contact_email: str | None = None


class TeamPatch(BaseModel):
    name: str | None = None
    slack_channel: str | None = None
    jira_project_key: str | None = None
    contact_email: str | None = None
```

- [ ] **Step 4: Run tests**

Run: `docker compose exec backend pytest tests/test_team_schemas.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/app/schemas/team.py backend/tests/test_team_schemas.py
git commit -m "schemas: team schemas"
```

---

### Task 10: Library schemas — expanded

**Files:**
- Modify: `backend/app/schemas/library.py`

- [ ] **Step 1: Write failing test**

Write `backend/tests/test_library_schemas.py`:

```python
from app.schemas.library import LibraryOut, MapVendorRequest
from app.models.library import Ecosystem, LicenseType


def test_library_out_includes_new_fields():
    lib = LibraryOut(
        id=1, asset_id=1, name="boto3", ecosystem=Ecosystem.pypi,
        current_version="1.34.0", latest_version="1.34.1",
        license_type=LicenseType.apache_2_0,
        is_outdated=True, has_vulnerability=False,
        is_eol=False, is_actively_exploited=True,
        vendor_id=7, parent_library_id=None, depth=0,
        last_checked_at=None,
    )
    d = lib.model_dump()
    assert d["license_type"] == "apache_2_0"
    assert d["is_actively_exploited"] is True
    assert d["depth"] == 0


def test_map_vendor_request():
    r = MapVendorRequest(vendor_id=7)
    assert r.vendor_id == 7
```

- [ ] **Step 2: Run to verify failure**

Run: `docker compose exec backend pytest tests/test_library_schemas.py -v`
Expected: FAIL.

- [ ] **Step 3: Overwrite `backend/app/schemas/library.py`**

```python
from pydantic import BaseModel
from datetime import datetime
from app.models.library import Ecosystem, LicenseType


class LibraryOut(BaseModel):
    id: int
    asset_id: int
    name: str
    ecosystem: Ecosystem
    current_version: str | None
    latest_version: str | None
    license_type: LicenseType
    is_outdated: bool
    has_vulnerability: bool
    is_eol: bool
    is_actively_exploited: bool
    vendor_id: int | None
    parent_library_id: int | None
    depth: int
    last_checked_at: datetime | None

    model_config = {"from_attributes": True}


class PaginatedLibraries(BaseModel):
    data: list[LibraryOut]
    total: int
    page: int
    per_page: int


class MapVendorRequest(BaseModel):
    vendor_id: int
```

- [ ] **Step 4: Run tests**

Run: `docker compose exec backend pytest tests/test_library_schemas.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/app/schemas/library.py backend/tests/test_library_schemas.py
git commit -m "schemas: library schemas with new fields + map-vendor request"
```

---

### Task 11: Supply-chain dashboard schema

**Files:**
- Create: `backend/app/schemas/dashboard.py`

- [ ] **Step 1: Write failing test**

Write `backend/tests/test_dashboard_schemas.py`:

```python
from app.schemas.dashboard import SupplyChainDashboard, IncidentBannerPayload, TierStats


def test_banner_when_no_incident_is_none():
    d = SupplyChainDashboard(
        active_incident=None,
        tier_stats=TierStats(tier_1_vendors=18, active_breaches=0, kev_matches=0, unowned_libraries=0),
        vendors=[],
        matrix=[],
    )
    assert d.active_incident is None


def test_incident_banner_payload():
    b = IncidentBannerPayload(
        vendor_slug="okta", vendor_name="Okta",
        title="session token exfiltration",
        blast_radius_assets=47, blast_radius_teams=12,
        disclosed_at=None, owning_team_name="Identity",
        owning_team_slack="#sec-identity",
    )
    assert b.vendor_slug == "okta"
```

- [ ] **Step 2: Run to verify failure**

Run: `docker compose exec backend pytest tests/test_dashboard_schemas.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement**

Write `backend/app/schemas/dashboard.py`:

```python
from datetime import datetime
from pydantic import BaseModel


class IncidentBannerPayload(BaseModel):
    vendor_slug: str
    vendor_name: str
    title: str | None
    blast_radius_assets: int
    blast_radius_teams: int
    disclosed_at: datetime | None
    owning_team_name: str | None
    owning_team_slack: str | None


class TierStats(BaseModel):
    tier_1_vendors: int
    active_breaches: int
    kev_matches: int
    unowned_libraries: int


class VendorRow(BaseModel):
    id: int
    name: str
    slug: str
    tier: str
    breach_status: str
    blast_radius_assets: int
    teams: int
    kev_count: int


class MatrixCell(BaseModel):
    vendor_id: int
    vendor_name: str
    tier: str
    has_breach: bool
    kev_count: int
    has_eol: bool
    has_gpl: bool
    assets: int
    teams: int


class SupplyChainDashboard(BaseModel):
    active_incident: IncidentBannerPayload | None
    tier_stats: TierStats
    vendors: list[VendorRow]
    matrix: list[MatrixCell]
```

- [ ] **Step 4: Run tests**

Run: `docker compose exec backend pytest tests/test_dashboard_schemas.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/app/schemas/dashboard.py backend/tests/test_dashboard_schemas.py
git commit -m "schemas: supply-chain dashboard payload"
```

---

## Phase 5 — Scanning Package: Pure Logic

### Task 12: License normalizer

**Files:**
- Create: `backend/app/scanning/__init__.py`
- Create: `backend/app/scanning/license_normalizer.py`
- Test: `backend/tests/test_license_normalizer.py`

- [ ] **Step 1: Write failing test**

Write `backend/tests/test_license_normalizer.py`:

```python
import pytest
from app.scanning.license_normalizer import to_enum
from app.models.library import LicenseType


@pytest.mark.parametrize("raw,expected", [
    (["MIT"], LicenseType.mit),
    (["MIT License"], LicenseType.mit),
    (["Apache-2.0"], LicenseType.apache_2_0),
    (["apache 2.0"], LicenseType.apache_2_0),
    (["BSD-3-Clause"], LicenseType.bsd_3_clause),
    (["BSD-2-Clause"], LicenseType.bsd_2_clause),
    (["ISC"], LicenseType.isc),
    (["GPL-2.0"], LicenseType.gpl_2),
    (["GPL-3.0-only"], LicenseType.gpl_3),
    (["LGPL-2.1"], LicenseType.lgpl),
    (["AGPL-3.0"], LicenseType.agpl),
    (["MPL-2.0"], LicenseType.mpl_2_0),
    (["Unlicense"], LicenseType.unlicense),
    (["Proprietary"], LicenseType.proprietary),
    (["SEE LICENSE IN file"], LicenseType.unknown),
    ([], LicenseType.unknown),
    (["Unknown weird thing"], LicenseType.unknown),
])
def test_to_enum(raw, expected):
    assert to_enum(raw) == expected


def test_gpl_wins_in_dual_license():
    # GPL classification should "contaminate" — if any entry is GPL, pick GPL.
    assert to_enum(["MIT", "GPL-3.0"]) == LicenseType.gpl_3
    assert to_enum(["Apache-2.0", "AGPL-3.0"]) == LicenseType.agpl
```

- [ ] **Step 2: Run to verify failure**

Run: `docker compose exec backend pytest tests/test_license_normalizer.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement**

Write `backend/app/scanning/__init__.py` as empty file, then `backend/app/scanning/license_normalizer.py`:

```python
import re
from app.models.library import LicenseType

_SPDX_MAP = {
    "mit": LicenseType.mit,
    "mit license": LicenseType.mit,
    "apache-2.0": LicenseType.apache_2_0,
    "apache 2.0": LicenseType.apache_2_0,
    "apache license 2.0": LicenseType.apache_2_0,
    "bsd-3-clause": LicenseType.bsd_3_clause,
    "bsd 3-clause": LicenseType.bsd_3_clause,
    "bsd-2-clause": LicenseType.bsd_2_clause,
    "bsd 2-clause": LicenseType.bsd_2_clause,
    "isc": LicenseType.isc,
    "mpl-2.0": LicenseType.mpl_2_0,
    "mpl 2.0": LicenseType.mpl_2_0,
    "unlicense": LicenseType.unlicense,
    "proprietary": LicenseType.proprietary,
}

# Contamination priority — strongest copyleft wins in multi-license packages.
_PRIORITY = [
    LicenseType.agpl,
    LicenseType.gpl_3,
    LicenseType.gpl_2,
    LicenseType.lgpl,
    LicenseType.mpl_2_0,
]


def _classify_single(s: str) -> LicenseType:
    s = s.strip().lower()
    if not s:
        return LicenseType.unknown
    if s in _SPDX_MAP:
        return _SPDX_MAP[s]
    if re.match(r"^agpl", s):
        return LicenseType.agpl
    if re.match(r"^gpl-3", s) or "gplv3" in s or re.match(r"^gpl 3", s):
        return LicenseType.gpl_3
    if re.match(r"^gpl-2", s) or "gplv2" in s or re.match(r"^gpl 2", s):
        return LicenseType.gpl_2
    if re.match(r"^lgpl", s):
        return LicenseType.lgpl
    return LicenseType.unknown


def to_enum(raw_licenses: list[str]) -> LicenseType:
    """Return the most-contaminating license in the list; unknown if empty."""
    classified = [_classify_single(s) for s in raw_licenses]
    for priority in _PRIORITY:
        if priority in classified:
            return priority
    for c in classified:
        if c != LicenseType.unknown:
            return c
    return LicenseType.unknown
```

- [ ] **Step 4: Run tests**

Run: `docker compose exec backend pytest tests/test_license_normalizer.py -v`
Expected: all 18 parametrized + 1 dual-license test pass.

- [ ] **Step 5: Commit**

```bash
git add backend/app/scanning/__init__.py backend/app/scanning/license_normalizer.py backend/tests/test_license_normalizer.py
git commit -m "scanning: license normalizer with GPL-contamination priority"
```

---

### Task 13: Prefix rules & CPE aliases

**Files:**
- Create: `backend/app/scanning/prefix_rules.py`
- Test: `backend/tests/test_prefix_rules.py`

- [ ] **Step 1: Write failing test**

Write `backend/tests/test_prefix_rules.py`:

```python
import pytest
from app.scanning.prefix_rules import PREFIX_RULES, CPE_VENDOR_ALIASES


@pytest.mark.parametrize("ecosystem,name,expected_slug", [
    ("npm", "@aws-sdk/client-s3", "aws"),
    ("npm", "@okta/okta-sdk-nodejs", "okta"),
    ("npm", "@azure/identity", "microsoft"),
    ("npm", "@google-cloud/storage", "google"),
    ("pypi", "azure-identity", "microsoft"),
    ("pypi", "google-cloud-storage", "google"),
    ("maven", "com.amazonaws.services:sdk-core", "aws"),
    ("maven", "org.springframework.boot:spring-boot", "vmware"),
])
def test_prefix_rules_match(ecosystem, name, expected_slug):
    for eco, rx, slug in PREFIX_RULES:
        if eco == ecosystem and rx.match(name):
            assert slug == expected_slug
            return
    pytest.fail(f"no rule matched {ecosystem}:{name}")


def test_cpe_aliases():
    assert CPE_VENDOR_ALIASES["amazon"] == "aws"
    assert CPE_VENDOR_ALIASES["google_llc"] == "google"
    assert CPE_VENDOR_ALIASES["microsoft_corporation"] == "microsoft"
```

- [ ] **Step 2: Run to verify failure**

Run: `docker compose exec backend pytest tests/test_prefix_rules.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement**

Write `backend/app/scanning/prefix_rules.py`:

```python
import re

# (ecosystem, regex, vendor_slug)
PREFIX_RULES: list[tuple[str, "re.Pattern[str]", str]] = [
    ("npm",   re.compile(r"^@aws-sdk/"),                 "aws"),
    ("npm",   re.compile(r"^@okta/"),                    "okta"),
    ("npm",   re.compile(r"^@azure/"),                   "microsoft"),
    ("npm",   re.compile(r"^@google-cloud/"),            "google"),
    ("pypi",  re.compile(r"^azure-"),                    "microsoft"),
    ("pypi",  re.compile(r"^google-cloud-"),             "google"),
    ("maven", re.compile(r"^com\.amazonaws(\.|:)"),      "aws"),
    ("maven", re.compile(r"^com\.google\.cloud(\.|:)"),  "google"),
    ("maven", re.compile(r"^org\.springframework(\.|:)"),"vmware"),
]

CPE_VENDOR_ALIASES: dict[str, str] = {
    "amazon": "aws",
    "amazon_web_services": "aws",
    "google_llc": "google",
    "microsoft_corporation": "microsoft",
}
```

- [ ] **Step 4: Run tests**

Run: `docker compose exec backend pytest tests/test_prefix_rules.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/app/scanning/prefix_rules.py backend/tests/test_prefix_rules.py
git commit -m "scanning: prefix rules + CPE vendor aliases"
```

---

### Task 14: Vendor resolver

**Files:**
- Create: `backend/app/scanning/vendor_resolver.py`
- Test: `backend/tests/test_vendor_resolver.py`

- [ ] **Step 1: Write failing test**

Write `backend/tests/test_vendor_resolver.py`:

```python
import logging
import pytest
from app.scanning.vendor_resolver import SBOMPackage, resolve_vendor


VENDORS = {"aws", "okta", "google", "microsoft", "stripe", "vmware"}


def pkg(name, ecosystem, cpe=None):
    return SBOMPackage(name=name, version="1.0.0", ecosystem=ecosystem,
                       cpe=cpe, purl=None, licenses=[])


def test_exact_match_wins(monkeypatch):
    from app.scanning import vendor_resolver
    monkeypatch.setitem(vendor_resolver.EXACT_MAP, ("pypi", "boto3"), "aws")
    assert resolve_vendor(pkg("boto3", "pypi"), VENDORS) == "aws"


def test_prefix_match():
    assert resolve_vendor(pkg("@aws-sdk/client-s3", "npm"), VENDORS) == "aws"


def test_cpe_match():
    p = pkg("unmapped-thing", "pypi",
            cpe="cpe:2.3:a:amazon:sdk:1.0:*:*:*:*:*:*:*")
    assert resolve_vendor(p, VENDORS) == "aws"


def test_cpe_alias_resolution():
    p = pkg("x", "pypi",
            cpe="cpe:2.3:a:google_llc:thing:1.0:*:*:*:*:*:*:*")
    assert resolve_vendor(p, VENDORS) == "google"


def test_no_match_returns_none():
    assert resolve_vendor(pkg("totally-random", "pypi"), VENDORS) is None


def test_cascade_exact_beats_prefix(monkeypatch, caplog):
    from app.scanning import vendor_resolver
    monkeypatch.setitem(vendor_resolver.EXACT_MAP, ("npm", "@aws-sdk/override"), "okta")
    caplog.set_level(logging.WARNING)
    assert resolve_vendor(pkg("@aws-sdk/override", "npm"), VENDORS) == "okta"
    # Conflict logged because prefix would say aws.
    assert any("resolver_conflict" in r.message for r in caplog.records)


def test_unknown_vendor_slug_ignored():
    # CPE says "stripe" but stripe not in vendors set → None.
    p = pkg("x", "pypi", cpe="cpe:2.3:a:not_in_vendors:y:1:*:*:*:*:*:*:*")
    assert resolve_vendor(p, {"aws"}) is None
```

- [ ] **Step 2: Run to verify failure**

Run: `docker compose exec backend pytest tests/test_vendor_resolver.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement**

Write `backend/app/scanning/vendor_resolver.py`:

```python
from __future__ import annotations
from dataclasses import dataclass
from typing import Optional
import logging
import re

from app.scanning.prefix_rules import PREFIX_RULES, CPE_VENDOR_ALIASES

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class SBOMPackage:
    name: str
    version: str
    ecosystem: str
    cpe: Optional[str]
    purl: Optional[str]
    licenses: list[str]


# (ecosystem, normalized_package_name) -> vendor slug.
# Populated at worker startup from vendor_package_mappings table.
EXACT_MAP: dict[tuple[str, str], str] = {}


_CPE_RE = re.compile(r"^cpe:2\.3:a:([^:]+):")


def _match_exact(pkg: SBOMPackage) -> Optional[str]:
    return EXACT_MAP.get((pkg.ecosystem, pkg.name))


def _match_prefix(pkg: SBOMPackage) -> Optional[str]:
    for eco, rx, slug in PREFIX_RULES:
        if eco == pkg.ecosystem and rx.match(pkg.name):
            return slug
    return None


def _match_cpe(pkg: SBOMPackage) -> Optional[str]:
    if not pkg.cpe:
        return None
    m = _CPE_RE.match(pkg.cpe)
    if not m:
        return None
    raw = m.group(1).lower()
    return CPE_VENDOR_ALIASES.get(raw, raw)


def resolve_vendor(pkg: SBOMPackage, vendor_slugs: set[str]) -> Optional[str]:
    """Return the vendor slug (present in `vendor_slugs`) for `pkg`, or None.

    Cascade: exact > prefix > CPE. First non-empty tier wins. If later tiers
    would have picked a *different* slug, log `resolver_conflict` — silent
    disagreement is the failure mode.
    """
    hits: list[tuple[str, str]] = []

    for label, fn in (("exact", _match_exact), ("prefix", _match_prefix), ("cpe", _match_cpe)):
        slug = fn(pkg)
        if slug and slug in vendor_slugs:
            hits.append((label, slug))

    if not hits:
        return None

    chosen = hits[0][1]
    others = {h[1] for h in hits[1:] if h[1] != chosen}
    if others:
        log.warning(
            "resolver_conflict pkg=%s:%s chosen=%s other=%s",
            pkg.ecosystem, pkg.name, chosen, sorted(others),
        )
    return chosen
```

- [ ] **Step 4: Run tests**

Run: `docker compose exec backend pytest tests/test_vendor_resolver.py -v`
Expected: all 7 tests pass.

- [ ] **Step 5: Commit**

```bash
git add backend/app/scanning/vendor_resolver.py backend/tests/test_vendor_resolver.py
git commit -m "scanning: three-tier vendor resolver with conflict logging"
```

---

## Phase 6 — Vendor Map Seed

### Task 15: Write the vendor_map.yaml seed data

**Files:**
- Create: `backend/app/scanning/vendor_map.yaml`

- [ ] **Step 1: Write the YAML**

Write `backend/app/scanning/vendor_map.yaml`:

```yaml
vendors:
  - slug: aws
    name: AWS
    website: https://aws.amazon.com
    criticality: tier_1
  - slug: okta
    name: Okta
    website: https://okta.com
    criticality: tier_1
  - slug: google
    name: Google
    website: https://cloud.google.com
    criticality: tier_1
  - slug: microsoft
    name: Microsoft
    website: https://azure.microsoft.com
    criticality: tier_1
  - slug: stripe
    name: Stripe
    website: https://stripe.com
    criticality: tier_1
  - slug: cloudflare
    name: Cloudflare
    website: https://cloudflare.com
    criticality: tier_1
  - slug: vmware
    name: VMware / Spring
    website: https://spring.io
    criticality: tier_2
  - slug: apache
    name: Apache Software Foundation
    website: https://apache.org
    criticality: tier_2
  - slug: ffmpeg
    name: FFmpeg
    website: https://ffmpeg.org
    criticality: tier_3

package_mappings:
  - {ecosystem: pypi, name: boto3,     vendor: aws}
  - {ecosystem: pypi, name: botocore,  vendor: aws}
  - {ecosystem: pypi, name: stripe,    vendor: stripe}
  - {ecosystem: pypi, name: google-api-core, vendor: google}
  - {ecosystem: npm,  name: stripe,        vendor: stripe}
  - {ecosystem: npm,  name: okta-auth-js,  vendor: okta}
  - {ecosystem: npm,  name: "@okta/okta-sdk-nodejs", vendor: okta}
  - {ecosystem: maven, name: "com.amazonaws:aws-java-sdk", vendor: aws}
  - {ecosystem: maven, name: "org.apache.logging.log4j:log4j-core", vendor: apache}
```

- [ ] **Step 2: Commit (no test — schema validated by loader in Task 16)**

```bash
git add backend/app/scanning/vendor_map.yaml
git commit -m "scanning: vendor_map seed data"
```

---

### Task 16: Idempotent seed loader

**Files:**
- Create: `backend/app/scanning/seed.py`
- Test: `backend/tests/integration/test_seed.py`

- [ ] **Step 1: Write failing test**

Write `backend/tests/integration/test_seed.py`:

```python
import pytest
from sqlalchemy import select

from app.scanning.seed import seed_from_yaml
from app.models.vendor import Vendor, VendorPackageMapping


YAML_PATH = "app/scanning/vendor_map.yaml"


@pytest.mark.asyncio
async def test_seed_inserts_vendors_and_mappings(mysql_db):
    await seed_from_yaml(mysql_db, YAML_PATH)
    vendors = (await mysql_db.execute(select(Vendor))).scalars().all()
    slugs = {v.slug for v in vendors}
    assert "aws" in slugs
    assert "okta" in slugs

    mappings = (await mysql_db.execute(select(VendorPackageMapping))).scalars().all()
    assert any(m.ecosystem == "pypi" and m.package_name == "boto3" for m in mappings)


@pytest.mark.asyncio
async def test_seed_is_idempotent(mysql_db):
    await seed_from_yaml(mysql_db, YAML_PATH)
    first = (await mysql_db.execute(select(Vendor))).scalars().all()
    await seed_from_yaml(mysql_db, YAML_PATH)
    second = (await mysql_db.execute(select(Vendor))).scalars().all()
    assert len(first) == len(second)


@pytest.mark.asyncio
async def test_seed_does_not_overwrite_existing(mysql_db):
    # Manually change a vendor's criticality, then re-seed; should NOT revert.
    from app.models.vendor import VendorCriticality
    await seed_from_yaml(mysql_db, YAML_PATH)
    v = (await mysql_db.execute(select(Vendor).where(Vendor.slug == "aws"))).scalar_one()
    v.criticality = VendorCriticality.tier_3
    await mysql_db.commit()

    await seed_from_yaml(mysql_db, YAML_PATH)
    v2 = (await mysql_db.execute(select(Vendor).where(Vendor.slug == "aws"))).scalar_one()
    assert v2.criticality == VendorCriticality.tier_3
```

- [ ] **Step 2: Run to verify failure**

Run: `docker compose exec backend pytest tests/integration/test_seed.py -v`
Expected: FAIL (`ModuleNotFoundError`).

- [ ] **Step 3: Implement**

Write `backend/app/scanning/seed.py`:

```python
from pathlib import Path
import yaml
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.vendor import Vendor, VendorCriticality, VendorPackageMapping


async def seed_from_yaml(db: AsyncSession, path: str | Path) -> None:
    """Idempotent: insert vendors and mappings if absent; never overwrite."""
    data = yaml.safe_load(Path(path).read_text())

    existing_slugs = {
        s for (s,) in (await db.execute(select(Vendor.slug))).all()
    }
    for v in data.get("vendors", []):
        if v["slug"] in existing_slugs:
            continue
        db.add(Vendor(
            slug=v["slug"],
            name=v["name"],
            website=v.get("website"),
            criticality=VendorCriticality(v.get("criticality", "tier_3")),
        ))
    await db.commit()

    slug_to_id = {
        s: i for (i, s) in (await db.execute(select(Vendor.id, Vendor.slug))).all()
    }
    existing_pairs = {
        (e, n) for (e, n) in (
            await db.execute(select(VendorPackageMapping.ecosystem, VendorPackageMapping.package_name))
        ).all()
    }
    for m in data.get("package_mappings", []):
        key = (m["ecosystem"], m["name"])
        if key in existing_pairs:
            continue
        vid = slug_to_id.get(m["vendor"])
        if not vid:
            continue
        db.add(VendorPackageMapping(
            ecosystem=m["ecosystem"],
            package_name=m["name"],
            vendor_id=vid,
        ))
    await db.commit()
```

- [ ] **Step 4: Run tests**

Run: `docker compose exec backend pytest tests/integration/test_seed.py -v`
Expected: all 3 tests pass.

- [ ] **Step 5: Commit**

```bash
git add backend/app/scanning/seed.py backend/tests/integration/test_seed.py
git commit -m "scanning: idempotent vendor_map YAML → DB seeder"
```

---

### Task 17: Wire seed into app startup

**Files:**
- Modify: `backend/app/main.py`

- [ ] **Step 1: Write failing test**

Write `backend/tests/integration/test_startup_seed.py`:

```python
import pytest
from sqlalchemy import select
from app.models.vendor import Vendor


@pytest.mark.asyncio
async def test_startup_event_seeds_vendors(client, mysql_db):
    # client fixture triggers app startup; after the first request, vendors exist.
    await client.get("/")
    vendors = (await mysql_db.execute(select(Vendor))).scalars().all()
    assert any(v.slug == "aws" for v in vendors)
```

- [ ] **Step 2: Run to verify failure**

Run: `docker compose exec backend pytest tests/integration/test_startup_seed.py -v`
Expected: FAIL.

- [ ] **Step 3: Add startup hook**

In `backend/app/main.py`, after the `app = FastAPI(...)` line add:

```python
@app.on_event("startup")
async def _seed_vendor_map():
    from pathlib import Path
    from app.database import SessionLocal  # async sessionmaker
    from app.scanning.seed import seed_from_yaml
    yaml_path = Path(__file__).parent / "scanning" / "vendor_map.yaml"
    async with SessionLocal() as db:
        await seed_from_yaml(db, yaml_path)
```

- [ ] **Step 4: Run tests**

Run: `docker compose exec backend pytest tests/integration/test_startup_seed.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/app/main.py backend/tests/integration/test_startup_seed.py
git commit -m "startup: seed vendor_map on app start"
```

---

### Task 18: Populate EXACT_MAP at worker startup

**Files:**
- Create: `backend/app/scanning/exact_map_loader.py`
- Test: `backend/tests/integration/test_exact_map_loader.py`

- [ ] **Step 1: Write failing test**

Write `backend/tests/integration/test_exact_map_loader.py`:

```python
import pytest
from app.scanning.seed import seed_from_yaml
from app.scanning.exact_map_loader import load_exact_map
from app.scanning import vendor_resolver


@pytest.mark.asyncio
async def test_load_exact_map_populates_dict(mysql_db):
    vendor_resolver.EXACT_MAP.clear()
    await seed_from_yaml(mysql_db, "app/scanning/vendor_map.yaml")
    await load_exact_map(mysql_db)
    assert vendor_resolver.EXACT_MAP[("pypi", "boto3")] == "aws"
    assert vendor_resolver.EXACT_MAP[("npm", "okta-auth-js")] == "okta"
```

- [ ] **Step 2: Run to verify failure**

Run: `docker compose exec backend pytest tests/integration/test_exact_map_loader.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement**

Write `backend/app/scanning/exact_map_loader.py`:

```python
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.vendor import Vendor, VendorPackageMapping
from app.scanning import vendor_resolver


async def load_exact_map(db: AsyncSession) -> None:
    """Refresh the in-memory EXACT_MAP from the database."""
    rows = (await db.execute(
        select(
            VendorPackageMapping.ecosystem,
            VendorPackageMapping.package_name,
            Vendor.slug,
        ).join(Vendor, Vendor.id == VendorPackageMapping.vendor_id)
    )).all()
    vendor_resolver.EXACT_MAP = {(eco, name): slug for eco, name, slug in rows}
```

- [ ] **Step 4: Run tests**

Run: `docker compose exec backend pytest tests/integration/test_exact_map_loader.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/app/scanning/exact_map_loader.py backend/tests/integration/test_exact_map_loader.py
git commit -m "scanning: EXACT_MAP loader from vendor_package_mappings"
```

---

## Phase 7 — Enrichment Caches

### Task 19: KEV cache

**Files:**
- Create: `backend/app/scanning/kev_cache.py`
- Test: `backend/tests/integration/test_kev_cache.py`

- [ ] **Step 1: Write failing test**

Write `backend/tests/integration/test_kev_cache.py`:

```python
import json
import pytest
from app.scanning.kev_cache import refresh_from_feed, contains


SAMPLE_FEED = {
    "vulnerabilities": [
        {"cveID": "CVE-2026-1141", "vendorProject": "Okta", "product": "Access",
         "vulnerabilityName": "session leak"},
        {"cveID": "CVE-2025-0001", "vendorProject": "Apache", "product": "Log4j",
         "vulnerabilityName": "rce"},
    ]
}


@pytest.mark.asyncio
async def test_refresh_and_contains_by_cpe(redis_client):
    await refresh_from_feed(redis_client, SAMPLE_FEED)
    assert await contains(redis_client, cpe="cpe:2.3:a:okta:access:1.0:*:*:*:*:*:*:*", purl=None)
    assert not await contains(redis_client, cpe="cpe:2.3:a:stripe:checkout:1:*:*:*:*:*:*:*", purl=None)


@pytest.mark.asyncio
async def test_refresh_replaces_previous_feed(redis_client):
    await refresh_from_feed(redis_client, SAMPLE_FEED)
    await refresh_from_feed(redis_client, {"vulnerabilities": []})
    assert not await contains(redis_client, cpe="cpe:2.3:a:okta:access:1.0:*:*:*:*:*:*:*", purl=None)


@pytest.mark.asyncio
async def test_contains_by_purl_vendor_hit(redis_client):
    # Feed match on vendor alone — useful when CPE is absent.
    await refresh_from_feed(redis_client, SAMPLE_FEED)
    assert await contains(redis_client, cpe=None, purl="pkg:maven/org.apache.logging.log4j/log4j-core@2.14.0")
```

- [ ] **Step 2: Run to verify failure**

Run: `docker compose exec backend pytest tests/integration/test_kev_cache.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement**

Write `backend/app/scanning/kev_cache.py`:

```python
from __future__ import annotations
import re
import redis.asyncio as aioredis

_CPE_VENDOR_PRODUCT = re.compile(r"^cpe:2\.3:a:([^:]+):([^:]+):")
_KEY_VP = "kev:vp"           # set of "<vendor>/<product>" (lowercase)
_KEY_VENDORS = "kev:vendor"  # set of "<vendor>" (lowercase)


def _norm(s: str) -> str:
    return s.lower().replace(" ", "_")


async def refresh_from_feed(client: aioredis.Redis, feed: dict) -> None:
    """Replace KEV cache with the contents of `feed` (CISA JSON shape)."""
    pipe = client.pipeline()
    pipe.delete(_KEY_VP, _KEY_VENDORS)
    for v in feed.get("vulnerabilities", []):
        vendor = _norm(v.get("vendorProject", ""))
        product = _norm(v.get("product", ""))
        if vendor:
            pipe.sadd(_KEY_VENDORS, vendor)
        if vendor and product:
            pipe.sadd(_KEY_VP, f"{vendor}/{product}")
    await pipe.execute()


async def contains(client: aioredis.Redis, cpe: str | None, purl: str | None) -> bool:
    if cpe:
        m = _CPE_VENDOR_PRODUCT.match(cpe)
        if m:
            vp = f"{_norm(m.group(1))}/{_norm(m.group(2))}"
            if await client.sismember(_KEY_VP, vp):
                return True
            if await client.sismember(_KEY_VENDORS, _norm(m.group(1))):
                return True
    if purl:
        # Crude extraction: the namespace between `pkg:<eco>/` and `/` or `@`.
        m = re.match(r"^pkg:[^/]+/([^/@]+)", purl)
        if m and await client.sismember(_KEY_VENDORS, _norm(m.group(1))):
            return True
    return False
```

- [ ] **Step 4: Run tests**

Run: `docker compose exec backend pytest tests/integration/test_kev_cache.py -v`
Expected: all 3 pass.

- [ ] **Step 5: Commit**

```bash
git add backend/app/scanning/kev_cache.py backend/tests/integration/test_kev_cache.py
git commit -m "scanning: KEV cache with CPE + vendor lookup"
```

---

### Task 20: EOL cache

**Files:**
- Create: `backend/app/scanning/eol_cache.py`
- Test: `backend/tests/integration/test_eol_cache.py`

- [ ] **Step 1: Write failing test**

Write `backend/tests/integration/test_eol_cache.py`:

```python
import pytest
from app.scanning.eol_cache import refresh_from_data, is_eol


SAMPLE = {
    ("pypi", "django"): [
        {"cycle": "3.2", "eol": True},
        {"cycle": "4.2", "eol": False},
    ],
    ("npm", "node"): [
        {"cycle": "16", "eol": True},
        {"cycle": "20", "eol": False},
    ],
}


@pytest.mark.asyncio
async def test_is_eol_by_major_version(redis_client):
    await refresh_from_data(redis_client, SAMPLE)
    assert await is_eol(redis_client, "pypi", "django", "3.2.10") is True
    assert await is_eol(redis_client, "pypi", "django", "4.2.1") is False


@pytest.mark.asyncio
async def test_is_eol_unknown_package_false(redis_client):
    await refresh_from_data(redis_client, SAMPLE)
    assert await is_eol(redis_client, "pypi", "notreal", "1.0.0") is False
```

- [ ] **Step 2: Run to verify failure**

Run: `docker compose exec backend pytest tests/integration/test_eol_cache.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement**

Write `backend/app/scanning/eol_cache.py`:

```python
from __future__ import annotations
import re
import redis.asyncio as aioredis

_KEY = "eol:{ecosystem}:{name}"


def _major(version: str) -> str:
    m = re.match(r"^(\d+)(?:\.(\d+))?", version or "")
    if not m:
        return ""
    return f"{m.group(1)}.{m.group(2)}" if m.group(2) else m.group(1)


async def refresh_from_data(
    client: aioredis.Redis,
    data: dict[tuple[str, str], list[dict]],
) -> None:
    """Replace cached EOL data. `data[(ecosystem, name)] = [{cycle, eol}, ...]`."""
    pipe = client.pipeline()
    for (eco, name), cycles in data.items():
        key = _KEY.format(ecosystem=eco, name=name)
        pipe.delete(key)
        for c in cycles:
            if c.get("eol") is True:
                pipe.sadd(key, c["cycle"])
    await pipe.execute()


async def is_eol(client: aioredis.Redis, ecosystem: str, name: str, version: str) -> bool:
    major = _major(version)
    if not major:
        return False
    key = _KEY.format(ecosystem=ecosystem, name=name)
    if await client.sismember(key, major):
        return True
    # Also try just the major number.
    if "." in major and await client.sismember(key, major.split(".")[0]):
        return True
    return False
```

- [ ] **Step 4: Run tests**

Run: `docker compose exec backend pytest tests/integration/test_eol_cache.py -v`
Expected: all 2 pass.

- [ ] **Step 5: Commit**

```bash
git add backend/app/scanning/eol_cache.py backend/tests/integration/test_eol_cache.py
git commit -m "scanning: EOL cache by ecosystem/name/major-version"
```

---

### Task 21: Celery beat refresh tasks

**Files:**
- Create: `backend/workers/enrichment.py`
- Modify: `backend/workers/celery_app.py`

- [ ] **Step 1: Write failing test**

Write `backend/tests/integration/test_enrichment_tasks.py`:

```python
import pytest
from unittest.mock import AsyncMock, patch
from workers.enrichment import refresh_kev_feed_async, refresh_eol_data_async


@pytest.mark.asyncio
async def test_refresh_kev_feed_fetches_and_caches(redis_client, monkeypatch):
    fake_feed = {"vulnerabilities": [
        {"cveID": "CVE-1", "vendorProject": "Okta", "product": "X"}
    ]}

    async def fake_get(self, url):
        class R:
            def raise_for_status(self): ...
            def json(self_): return fake_feed
        return R()

    import httpx
    monkeypatch.setattr(httpx.AsyncClient, "get", fake_get)

    await refresh_kev_feed_async(redis_client)
    from app.scanning.kev_cache import contains
    assert await contains(redis_client, cpe="cpe:2.3:a:okta:x:1:*:*:*:*:*:*:*", purl=None)


@pytest.mark.asyncio
async def test_refresh_eol_data_caches(redis_client, monkeypatch):
    async def fake_get(self, url):
        class R:
            def raise_for_status(self): ...
            def json(self_):
                return [{"cycle": "3.10", "eol": True}]
        return R()
    import httpx
    monkeypatch.setattr(httpx.AsyncClient, "get", fake_get)

    await refresh_eol_data_async(redis_client, [("pypi", "python")])
    from app.scanning.eol_cache import is_eol
    assert await is_eol(redis_client, "pypi", "python", "3.10.7") is True
```

- [ ] **Step 2: Run to verify failure**

Run: `docker compose exec backend pytest tests/integration/test_enrichment_tasks.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement**

Write `backend/workers/enrichment.py`:

```python
from __future__ import annotations
import asyncio
import httpx
import redis.asyncio as aioredis

from workers.celery_app import celery_app
from app.config import get_settings
from app.scanning import kev_cache, eol_cache

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EOL_URL = "https://endoflife.date/api/{name}.json"


async def refresh_kev_feed_async(client: aioredis.Redis) -> None:
    async with httpx.AsyncClient(timeout=30) as http:
        resp = await http.get(KEV_URL)
        resp.raise_for_status()
        feed = resp.json()
    await kev_cache.refresh_from_feed(client, feed)


async def refresh_eol_data_async(
    client: aioredis.Redis,
    packages: list[tuple[str, str]],
) -> None:
    data: dict[tuple[str, str], list[dict]] = {}
    async with httpx.AsyncClient(timeout=30) as http:
        for ecosystem, name in packages:
            try:
                resp = await http.get(EOL_URL.format(name=name))
                resp.raise_for_status()
                data[(ecosystem, name)] = resp.json()
            except Exception:
                continue
    await eol_cache.refresh_from_data(client, data)


def _redis_client() -> aioredis.Redis:
    return aioredis.from_url(get_settings().redis_url, decode_responses=True)


# EOL tracker limits requests; we fetch a curated set each run.
_EOL_WATCHLIST: list[tuple[str, str]] = [
    ("pypi", "python"),
    ("pypi", "django"),
    ("npm", "nodejs"),
    ("maven", "java"),
]


@celery_app.task(name="workers.enrichment.refresh_kev_feed")
def refresh_kev_feed():
    client = _redis_client()
    try:
        asyncio.run(refresh_kev_feed_async(client))
    finally:
        asyncio.run(client.aclose())


@celery_app.task(name="workers.enrichment.refresh_eol_data")
def refresh_eol_data():
    client = _redis_client()
    try:
        asyncio.run(refresh_eol_data_async(client, _EOL_WATCHLIST))
    finally:
        asyncio.run(client.aclose())
```

- [ ] **Step 4: Register beat schedule**

Open `backend/workers/celery_app.py` and append to the existing `celery_app.conf.beat_schedule` dict:

```python
celery_app.conf.beat_schedule.update({
    "refresh-kev-every-6h": {
        "task": "workers.enrichment.refresh_kev_feed",
        "schedule": 6 * 60 * 60,
    },
    "refresh-eol-every-24h": {
        "task": "workers.enrichment.refresh_eol_data",
        "schedule": 24 * 60 * 60,
    },
})
```

Add import at top if missing: `import workers.enrichment  # noqa: F401`

- [ ] **Step 5: Run tests**

Run: `docker compose exec backend pytest tests/integration/test_enrichment_tasks.py -v`
Expected: both pass.

- [ ] **Step 6: Commit**

```bash
git add backend/workers/enrichment.py backend/workers/celery_app.py backend/tests/integration/test_enrichment_tasks.py
git commit -m "workers: KEV + EOL refresh beat tasks"
```

---

## Phase 8 — SBOM Tool & Worker

### Task 22: Syft SBOM wrapper

**Files:**
- Create: `backend/app/scanning/sbom_tool.py`
- Create: `backend/tests/fixtures/syft_output.json`
- Test: `backend/tests/test_sbom_tool.py`

- [ ] **Step 1: Create fixture JSON (pinned CycloneDX)**

Write `backend/tests/fixtures/syft_output.json`:

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "components": [
    {
      "bom-ref": "pkg:pypi/fastapi@0.111.0",
      "type": "library",
      "name": "fastapi",
      "version": "0.111.0",
      "purl": "pkg:pypi/fastapi@0.111.0",
      "licenses": [{"license": {"id": "MIT"}}]
    },
    {
      "bom-ref": "pkg:pypi/starlette@0.37.2",
      "type": "library",
      "name": "starlette",
      "version": "0.37.2",
      "purl": "pkg:pypi/starlette@0.37.2",
      "licenses": [{"license": {"id": "BSD-3-Clause"}}]
    },
    {
      "bom-ref": "pkg:pypi/boto3@1.34.0",
      "type": "library",
      "name": "boto3",
      "version": "1.34.0",
      "purl": "pkg:pypi/boto3@1.34.0",
      "licenses": [{"license": {"id": "Apache-2.0"}}],
      "cpe": "cpe:2.3:a:amazon:boto3:1.34.0:*:*:*:*:*:*:*"
    }
  ],
  "dependencies": [
    {"ref": "pkg:pypi/fastapi@0.111.0", "dependsOn": ["pkg:pypi/starlette@0.37.2"]},
    {"ref": "pkg:pypi/starlette@0.37.2", "dependsOn": []},
    {"ref": "pkg:pypi/boto3@1.34.0", "dependsOn": []}
  ]
}
```

- [ ] **Step 2: Write failing test**

Write `backend/tests/test_sbom_tool.py`:

```python
import json
from pathlib import Path
from app.scanning.sbom_tool import parse_cyclonedx


FIXTURE = Path(__file__).parent / "fixtures" / "syft_output.json"


def test_parse_packages():
    sbom = parse_cyclonedx(json.loads(FIXTURE.read_text()))
    names = {p.name for p in sbom.packages}
    assert names == {"fastapi", "starlette", "boto3"}


def test_parse_edges_includes_starlette_as_transitive_of_fastapi():
    sbom = parse_cyclonedx(json.loads(FIXTURE.read_text()))
    edges = [(e.parent, e.child, e.depth) for e in sbom.edges]
    assert (("fastapi", "0.111.0"), ("starlette", "0.37.2"), 1) in edges


def test_parse_extracts_cpe_when_present():
    sbom = parse_cyclonedx(json.loads(FIXTURE.read_text()))
    boto = next(p for p in sbom.packages if p.name == "boto3")
    assert boto.cpe == "cpe:2.3:a:amazon:boto3:1.34.0:*:*:*:*:*:*:*"
    assert boto.purl == "pkg:pypi/boto3@1.34.0"


def test_parse_licenses_list():
    sbom = parse_cyclonedx(json.loads(FIXTURE.read_text()))
    star = next(p for p in sbom.packages if p.name == "starlette")
    assert star.licenses == ["BSD-3-Clause"]
```

- [ ] **Step 3: Run to verify failure**

Run: `docker compose exec backend pytest tests/test_sbom_tool.py -v`
Expected: FAIL.

- [ ] **Step 4: Implement**

Write `backend/app/scanning/sbom_tool.py`:

```python
from __future__ import annotations
import re
import subprocess
import json
from dataclasses import dataclass, field

from app.scanning.vendor_resolver import SBOMPackage

_PURL_RE = re.compile(r"^pkg:(?P<eco>[^/]+)/(?P<path>[^@]+)@(?P<ver>.+)$")

# Syft eco name -> our ecosystem enum key
_ECO_MAP = {
    "pypi": "pypi",
    "npm": "npm",
    "maven": "maven",
    "gem": "gem",
}


@dataclass
class SBOMEdge:
    parent: tuple[str, str]  # (name, version)
    child: tuple[str, str]
    depth: int


@dataclass
class SBOM:
    packages: list[SBOMPackage] = field(default_factory=list)
    edges: list[SBOMEdge] = field(default_factory=list)


def _parse_purl(purl: str) -> tuple[str, str, str] | None:
    m = _PURL_RE.match(purl or "")
    if not m:
        return None
    eco = _ECO_MAP.get(m.group("eco"))
    if not eco:
        return None
    name = m.group("path").split("/", 1)[-1]  # strip namespace for lookup key
    return eco, name, m.group("ver")


def _ref_to_key(components_by_ref: dict[str, dict], ref: str) -> tuple[str, str] | None:
    c = components_by_ref.get(ref)
    if not c:
        return None
    return (c["name"], c.get("version", ""))


def parse_cyclonedx(doc: dict) -> SBOM:
    packages: list[SBOMPackage] = []
    components_by_ref: dict[str, dict] = {}

    for c in doc.get("components", []):
        ref = c.get("bom-ref") or c.get("purl") or c["name"]
        components_by_ref[ref] = c
        licenses = [
            (l.get("license") or {}).get("id")
            for l in c.get("licenses", [])
            if (l.get("license") or {}).get("id")
        ]
        parsed = _parse_purl(c.get("purl", ""))
        ecosystem = parsed[0] if parsed else "pypi"
        packages.append(SBOMPackage(
            name=c["name"],
            version=c.get("version", ""),
            ecosystem=ecosystem,
            cpe=c.get("cpe"),
            purl=c.get("purl"),
            licenses=licenses,
        ))

    # Compute edges with depth via BFS from roots.
    deps_by_ref: dict[str, list[str]] = {
        d["ref"]: d.get("dependsOn", []) for d in doc.get("dependencies", [])
    }

    # depth 0 is every component; depth increases with each step down a depends-on chain.
    depth_of: dict[tuple[str, str], int] = {
        (c["name"], c.get("version", "")): 0 for c in doc.get("components", [])
    }
    edges: list[SBOMEdge] = []
    queue: list[tuple[str, int]] = [(r, 0) for r in deps_by_ref.keys()]
    seen: set[tuple[str, str]] = set()
    while queue:
        ref, depth = queue.pop(0)
        parent_key = _ref_to_key(components_by_ref, ref)
        if not parent_key:
            continue
        for child_ref in deps_by_ref.get(ref, []):
            child_key = _ref_to_key(components_by_ref, child_ref)
            if not child_key:
                continue
            edge = (parent_key, child_key)
            if edge in seen:
                continue
            seen.add(edge)
            child_depth = depth + 1
            depth_of[child_key] = max(depth_of.get(child_key, 0), child_depth)
            edges.append(SBOMEdge(parent=parent_key, child=child_key, depth=child_depth))
            queue.append((child_ref, child_depth))
    return SBOM(packages=packages, edges=edges)


def generate(asset_target: str) -> SBOM:
    """Invoke `syft <target> -o cyclonedx-json` and parse the result."""
    proc = subprocess.run(
        ["syft", asset_target, "-o", "cyclonedx-json"],
        capture_output=True, text=True, check=True,
    )
    return parse_cyclonedx(json.loads(proc.stdout))
```

- [ ] **Step 5: Run tests**

Run: `docker compose exec backend pytest tests/test_sbom_tool.py -v`
Expected: all 4 pass.

- [ ] **Step 6: Commit**

```bash
git add backend/app/scanning/sbom_tool.py backend/tests/test_sbom_tool.py backend/tests/fixtures/syft_output.json
git commit -m "scanning: Syft SBOM wrapper + CycloneDX parser"
```

---

### Task 23: Implement run_sca_scan worker

**Files:**
- Modify: `backend/workers/scans.py`
- Test: `backend/tests/integration/test_sca_scan.py`

- [ ] **Step 1: Write failing integration test**

Write `backend/tests/integration/test_sca_scan.py`:

```python
import json
from pathlib import Path
import pytest
from sqlalchemy import select
from unittest.mock import patch

from app.models.asset import Asset, AssetType
from app.models.library import Library, LicenseType
from app.models.vendor import Vendor, VendorCriticality
from app.scanning.sbom_tool import parse_cyclonedx, SBOM
from workers.scans import run_sca_scan_async


FIXTURE = Path(__file__).parent.parent / "fixtures" / "syft_output.json"


@pytest.mark.asyncio
async def test_run_sca_scan_persists_libraries_and_edges(mysql_db, redis_client):
    # Seed AWS vendor + boto3 exact mapping.
    aws = Vendor(name="AWS", slug="aws", criticality=VendorCriticality.tier_1)
    mysql_db.add(aws)
    await mysql_db.commit()
    await mysql_db.refresh(aws)

    from app.models.vendor import VendorPackageMapping
    mysql_db.add(VendorPackageMapping(ecosystem="pypi", package_name="boto3", vendor_id=aws.id))
    await mysql_db.commit()

    asset = Asset(name="service-a", type=AssetType.domain)
    mysql_db.add(asset)
    await mysql_db.commit()
    await mysql_db.refresh(asset)

    sbom = parse_cyclonedx(json.loads(FIXTURE.read_text()))
    with patch("app.scanning.sbom_tool.generate", return_value=sbom):
        await run_sca_scan_async(mysql_db, redis_client, asset.id)

    libs = (await mysql_db.execute(select(Library).where(Library.asset_id == asset.id))).scalars().all()
    by_name = {l.name: l for l in libs}
    assert set(by_name) == {"fastapi", "starlette", "boto3"}

    # boto3 resolved to AWS via exact map.
    assert by_name["boto3"].vendor_id == aws.id
    # starlette is transitive of fastapi.
    assert by_name["starlette"].parent_library_id == by_name["fastapi"].id
    assert by_name["starlette"].depth == 1
    # license enum applied.
    assert by_name["fastapi"].license_type == LicenseType.mit
    assert by_name["boto3"].license_type == LicenseType.apache_2_0
```

- [ ] **Step 2: Run to verify failure**

Run: `docker compose exec backend pytest tests/integration/test_sca_scan.py -v`
Expected: FAIL (`run_sca_scan_async` not defined).

- [ ] **Step 3: Implement**

Replace `run_sca_scan` in `backend/workers/scans.py` with:

```python
from __future__ import annotations
import asyncio
from datetime import datetime
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession
import redis.asyncio as aioredis

from workers.celery_app import celery_app
from app.database import SessionLocal
from app.config import get_settings
from app.models.asset import Asset, ScanJob, ScanJobType, ScanJobStatus
from app.models.library import Library, LicenseType, Ecosystem
from app.models.vendor import Vendor
from app.scanning import sbom_tool, vendor_resolver, license_normalizer, kev_cache, eol_cache
from app.scanning.exact_map_loader import load_exact_map


async def _upsert_library(
    db: AsyncSession, asset_id: int, pkg, vendor_id: int | None,
    license_type: LicenseType, is_actively_exploited: bool, is_eol: bool,
) -> Library:
    existing = (await db.execute(
        select(Library).where(
            Library.asset_id == asset_id,
            Library.name == pkg.name,
            Library.ecosystem == Ecosystem(pkg.ecosystem),
            Library.current_version == pkg.version,
        )
    )).scalar_one_or_none()
    if existing:
        existing.vendor_id = vendor_id
        existing.license_type = license_type
        existing.is_actively_exploited = is_actively_exploited
        existing.is_eol = is_eol
        existing.last_checked_at = datetime.utcnow()
        return existing
    lib = Library(
        asset_id=asset_id, name=pkg.name, ecosystem=Ecosystem(pkg.ecosystem),
        current_version=pkg.version, license_type=license_type,
        vendor_id=vendor_id, is_actively_exploited=is_actively_exploited, is_eol=is_eol,
        last_checked_at=datetime.utcnow(),
    )
    db.add(lib)
    await db.flush()
    return lib


async def run_sca_scan_async(db: AsyncSession, redis: aioredis.Redis, asset_id: int) -> None:
    await load_exact_map(db)
    asset = await db.get(Asset, asset_id)
    if asset is None:
        raise ValueError(f"asset {asset_id} not found")

    job = ScanJob(asset_id=asset_id, type=ScanJobType.sca,
                  status=ScanJobStatus.running, started_at=datetime.utcnow())
    db.add(job)
    await db.commit()

    try:
        sbom = sbom_tool.generate(asset.url or asset.ip_range or asset.name)

        vendor_rows = (await db.execute(select(Vendor.id, Vendor.slug))).all()
        slug_to_id = {s: i for (i, s) in vendor_rows}
        vendor_slugs = set(slug_to_id.keys())

        # Pass 1 — upsert libraries.
        lib_by_key: dict[tuple[str, str], int] = {}
        for pkg in sbom.packages:
            slug = vendor_resolver.resolve_vendor(pkg, vendor_slugs)
            row = await _upsert_library(
                db, asset_id, pkg,
                vendor_id=slug_to_id.get(slug) if slug else None,
                license_type=license_normalizer.to_enum(pkg.licenses),
                is_actively_exploited=await kev_cache.contains(redis, pkg.cpe, pkg.purl),
                is_eol=await eol_cache.is_eol(redis, pkg.ecosystem, pkg.name, pkg.version),
            )
            lib_by_key[(pkg.name, pkg.version)] = row.id

        # Pass 2 — wire transitive edges.
        for e in sbom.edges:
            child_id = lib_by_key.get(e.child)
            parent_id = lib_by_key.get(e.parent)
            if child_id and parent_id:
                await db.execute(
                    update(Library).where(Library.id == child_id)
                    .values(parent_library_id=parent_id, depth=e.depth)
                )

        asset.last_scan_at = datetime.utcnow()
        job.status = ScanJobStatus.done
        job.completed_at = datetime.utcnow()
        await db.commit()
    except Exception as e:
        job.status = ScanJobStatus.failed
        job.error_message = str(e)
        job.completed_at = datetime.utcnow()
        await db.commit()
        raise


@celery_app.task(bind=True, name="workers.scans.run_sca_scan")
def run_sca_scan(self, asset_id: int):
    """Sync Celery entrypoint — delegates to the async implementation."""
    async def _runner():
        async with SessionLocal() as db:
            redis = aioredis.from_url(get_settings().redis_url, decode_responses=True)
            try:
                await run_sca_scan_async(db, redis, asset_id)
            finally:
                await redis.aclose()

    asyncio.run(_runner())
```

Note: keep the other existing tasks (`run_vuln_scan`, `run_ssl_check`, `check_scan_schedule`, `run_daily_sca`) untouched.

- [ ] **Step 4: Run integration test**

Run: `docker compose exec backend pytest tests/integration/test_sca_scan.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/workers/scans.py backend/tests/integration/test_sca_scan.py
git commit -m "workers: implement run_sca_scan with two-pass persist + transitive edges"
```

---

## Phase 9 — API Endpoints

### Task 24: `GET /vendors` list + detail

**Files:**
- Create: `backend/app/api/v1/vendors.py`
- Modify: `backend/app/main.py`
- Test: `backend/tests/integration/test_vendors_api.py`

- [ ] **Step 1: Write failing test**

Write `backend/tests/integration/test_vendors_api.py`:

```python
import pytest
from app.models.vendor import Vendor, VendorCriticality, BreachStatus


@pytest.mark.asyncio
async def test_list_vendors(client, mysql_db, admin_token):
    mysql_db.add_all([
        Vendor(name="AWS", slug="aws", criticality=VendorCriticality.tier_1),
        Vendor(name="Okta", slug="okta", criticality=VendorCriticality.tier_1,
               breach_status=BreachStatus.active_incident),
    ])
    await mysql_db.commit()
    r = await client.get("/api/v1/vendors", cookies={"session": admin_token})
    assert r.status_code == 200
    data = r.json()["data"]
    assert {v["slug"] for v in data} == {"aws", "okta"}


@pytest.mark.asyncio
async def test_list_vendors_filter_breach_status(client, mysql_db, admin_token):
    mysql_db.add_all([
        Vendor(name="AWS", slug="aws", criticality=VendorCriticality.tier_1),
        Vendor(name="Okta", slug="okta", criticality=VendorCriticality.tier_1,
               breach_status=BreachStatus.active_incident),
    ])
    await mysql_db.commit()
    r = await client.get("/api/v1/vendors?breach_status=active_incident",
                        cookies={"session": admin_token})
    assert r.status_code == 200
    data = r.json()["data"]
    assert [v["slug"] for v in data] == ["okta"]


@pytest.mark.asyncio
async def test_get_vendor_detail(client, mysql_db, admin_token):
    v = Vendor(name="AWS", slug="aws", criticality=VendorCriticality.tier_1)
    mysql_db.add(v)
    await mysql_db.commit()
    await mysql_db.refresh(v)
    r = await client.get(f"/api/v1/vendors/{v.id}", cookies={"session": admin_token})
    assert r.status_code == 200
    body = r.json()
    assert body["slug"] == "aws"
    assert "blast_radius_assets" in body
```

- [ ] **Step 2: Run to verify failure**

Run: `docker compose exec backend pytest tests/integration/test_vendors_api.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement router**

Write `backend/app/api/v1/vendors.py`:

```python
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, distinct

from app.database import get_db
from app.auth.middleware import get_current_user, require_admin
from app.models.vendor import Vendor, VendorCriticality, BreachStatus
from app.models.library import Library
from app.models.asset import Asset
from app.models.user import User
from app.schemas.vendor import VendorOut, VendorDetail, VendorPatch, PaginatedVendors

router = APIRouter(prefix="/vendors", tags=["vendors"])


@router.get("", response_model=PaginatedVendors)
async def list_vendors(
    page: int = 1, per_page: int = 50,
    tier: VendorCriticality | None = None,
    breach_status: BreachStatus | None = None,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    q = select(Vendor)
    if tier:
        q = q.where(Vendor.criticality == tier)
    if breach_status:
        q = q.where(Vendor.breach_status == breach_status)
    total = (await db.execute(select(func.count()).select_from(q.subquery()))).scalar_one()
    result = await db.execute(q.offset((page - 1) * per_page).limit(per_page))
    return PaginatedVendors(
        data=list(result.scalars().all()),
        total=total, page=page, per_page=per_page,
    )


@router.get("/{vendor_id}", response_model=VendorDetail)
async def get_vendor(
    vendor_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    v = await db.get(Vendor, vendor_id)
    if not v:
        raise HTTPException(status_code=404, detail="Vendor not found")

    assets = (await db.execute(
        select(func.count(distinct(Library.asset_id))).where(Library.vendor_id == vendor_id)
    )).scalar_one()
    teams = (await db.execute(
        select(func.count(distinct(Asset.team_id)))
        .join(Library, Library.asset_id == Asset.id)
        .where(Library.vendor_id == vendor_id, Asset.team_id.is_not(None))
    )).scalar_one()
    kev = (await db.execute(
        select(func.count()).select_from(Library)
        .where(Library.vendor_id == vendor_id, Library.is_actively_exploited.is_(True))
    )).scalar_one()

    return VendorDetail(
        **VendorOut.model_validate(v).model_dump(),
        blast_radius_assets=int(assets),
        blast_radius_teams=int(teams),
        kev_matches=int(kev),
    )


@router.patch("/{vendor_id}", response_model=VendorOut)
async def patch_vendor(
    vendor_id: int,
    patch: VendorPatch,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_admin),
):
    v = await db.get(Vendor, vendor_id)
    if not v:
        raise HTTPException(status_code=404, detail="Vendor not found")
    for k, val in patch.model_dump(exclude_unset=True).items():
        setattr(v, k, val)
    await db.commit()
    await db.refresh(v)
    return v
```

- [ ] **Step 4: Mount in main.py**

In `backend/app/main.py`, after the existing `from app.api.v1...` imports add:

```python
from app.api.v1.vendors import router as vendors_router
```

Then in the `api_v1.include_router(...)` block, add:

```python
api_v1.include_router(vendors_router)
```

- [ ] **Step 5: Run tests**

Run: `docker compose exec backend pytest tests/integration/test_vendors_api.py -v`
Expected: all 3 pass.

- [ ] **Step 6: Commit**

```bash
git add backend/app/api/v1/vendors.py backend/app/main.py backend/tests/integration/test_vendors_api.py
git commit -m "api: /vendors list, detail (with blast radius), patch"
```

---

### Task 25: `PATCH /vendors/{id}` admin-only guard test

**Files:**
- Test: `backend/tests/integration/test_vendors_api_auth.py`

- [ ] **Step 1: Add failing test**

Write `backend/tests/integration/test_vendors_api_auth.py`:

```python
import pytest
from datetime import datetime, timedelta
from app.models.user import User, OAuthProvider, UserRole, Session as UserSession
from app.models.vendor import Vendor, VendorCriticality
from app.auth.session import hash_token


@pytest.mark.asyncio
async def test_patch_vendor_forbidden_for_analyst(client, mysql_db):
    analyst = User(email="a@t.com", name="A",
                   oauth_provider=OAuthProvider.google, oauth_sub="s-a",
                   role=UserRole.analyst)
    mysql_db.add(analyst)
    await mysql_db.commit()
    await mysql_db.refresh(analyst)
    tok = "analyst-token-" + "x" * 48
    mysql_db.add(UserSession(
        user_id=analyst.id, token_hash=hash_token(tok),
        expires_at=datetime.utcnow() + timedelta(hours=1),
    ))
    v = Vendor(name="V", slug="v", criticality=VendorCriticality.tier_3)
    mysql_db.add(v)
    await mysql_db.commit()
    await mysql_db.refresh(v)

    r = await client.patch(f"/api/v1/vendors/{v.id}",
                           json={"breach_status": "none"},
                           cookies={"session": tok})
    assert r.status_code == 403
```

- [ ] **Step 2: Run — should pass (admin guard already in router from Task 24)**

Run: `docker compose exec backend pytest tests/integration/test_vendors_api_auth.py -v`
Expected: PASS.

- [ ] **Step 3: Commit**

```bash
git add backend/tests/integration/test_vendors_api_auth.py
git commit -m "test: verify PATCH /vendors admin-only guard"
```

---

### Task 26: `POST /libraries/{id}/map-vendor` + `?unmapped=true` filter

**Files:**
- Modify: `backend/app/api/v1/libraries.py`
- Test: `backend/tests/integration/test_libraries_api_vendor.py`

- [ ] **Step 1: Write failing test**

Write `backend/tests/integration/test_libraries_api_vendor.py`:

```python
import pytest
from sqlalchemy import select
from app.models.asset import Asset, AssetType
from app.models.library import Library, Ecosystem, LicenseType
from app.models.vendor import Vendor, VendorCriticality, VendorPackageMapping


@pytest.mark.asyncio
async def test_list_libraries_unmapped_filter(client, mysql_db, admin_token):
    a = Asset(name="a.example.com", type=AssetType.domain)
    mysql_db.add(a)
    await mysql_db.commit()
    await mysql_db.refresh(a)

    v = Vendor(name="AWS", slug="aws", criticality=VendorCriticality.tier_1)
    mysql_db.add(v)
    await mysql_db.commit()
    await mysql_db.refresh(v)

    mysql_db.add_all([
        Library(asset_id=a.id, name="boto3", ecosystem=Ecosystem.pypi,
                license_type=LicenseType.apache_2_0, vendor_id=v.id),
        Library(asset_id=a.id, name="weirdlib", ecosystem=Ecosystem.pypi,
                license_type=LicenseType.unknown, vendor_id=None),
    ])
    await mysql_db.commit()

    r = await client.get("/api/v1/libraries?unmapped=true",
                        cookies={"session": admin_token})
    assert r.status_code == 200
    names = [x["name"] for x in r.json()["data"]]
    assert names == ["weirdlib"]


@pytest.mark.asyncio
async def test_map_vendor_creates_mapping_and_updates_library(client, mysql_db, admin_token):
    a = Asset(name="a.example.com", type=AssetType.domain)
    v = Vendor(name="Okta", slug="okta", criticality=VendorCriticality.tier_1)
    mysql_db.add_all([a, v])
    await mysql_db.commit()
    await mysql_db.refresh(a)
    await mysql_db.refresh(v)

    lib = Library(asset_id=a.id, name="okta-helper", ecosystem=Ecosystem.pypi,
                  license_type=LicenseType.unknown, vendor_id=None)
    mysql_db.add(lib)
    await mysql_db.commit()
    await mysql_db.refresh(lib)

    r = await client.post(f"/api/v1/libraries/{lib.id}/map-vendor",
                          json={"vendor_id": v.id},
                          cookies={"session": admin_token})
    assert r.status_code == 200

    await mysql_db.refresh(lib)
    assert lib.vendor_id == v.id

    mapping = (await mysql_db.execute(
        select(VendorPackageMapping).where(
            VendorPackageMapping.ecosystem == "pypi",
            VendorPackageMapping.package_name == "okta-helper",
        )
    )).scalar_one()
    assert mapping.vendor_id == v.id
```

- [ ] **Step 2: Run to verify failure**

Run: `docker compose exec backend pytest tests/integration/test_libraries_api_vendor.py -v`
Expected: FAIL.

- [ ] **Step 3: Modify `backend/app/api/v1/libraries.py`**

Overwrite the file:

```python
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, update, func

from app.database import get_db
from app.auth.middleware import get_current_user, require_admin
from app.models.library import Library
from app.models.vendor import Vendor, VendorPackageMapping
from app.models.user import User
from app.schemas.library import LibraryOut, PaginatedLibraries, MapVendorRequest

router = APIRouter(prefix="/libraries", tags=["libraries"])


@router.get("", response_model=PaginatedLibraries)
async def list_libraries(
    page: int = 1,
    per_page: int = 25,
    asset_id: int | None = None,
    is_outdated: bool | None = None,
    has_vulnerability: bool | None = None,
    unmapped: bool | None = None,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    q = select(Library)
    if asset_id:
        q = q.where(Library.asset_id == asset_id)
    if is_outdated is not None:
        q = q.where(Library.is_outdated == is_outdated)
    if has_vulnerability is not None:
        q = q.where(Library.has_vulnerability == has_vulnerability)
    if unmapped:
        q = q.where(Library.vendor_id.is_(None))
    total = (await db.execute(select(func.count()).select_from(q.subquery()))).scalar_one()
    result = await db.execute(q.offset((page - 1) * per_page).limit(per_page))
    return PaginatedLibraries(
        data=list(result.scalars().all()), total=total, page=page, per_page=per_page,
    )


@router.get("/{library_id}", response_model=LibraryOut)
async def get_library(
    library_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    lib = await db.get(Library, library_id)
    if not lib:
        raise HTTPException(status_code=404, detail="Library not found")
    return lib


@router.post("/{library_id}/map-vendor", response_model=LibraryOut)
async def map_vendor(
    library_id: int,
    req: MapVendorRequest,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_admin),
):
    lib = await db.get(Library, library_id)
    if not lib:
        raise HTTPException(status_code=404, detail="Library not found")
    vendor = await db.get(Vendor, req.vendor_id)
    if not vendor:
        raise HTTPException(status_code=400, detail="Vendor not found")

    # Update this library.
    lib.vendor_id = vendor.id

    # Upsert VendorPackageMapping so future scans auto-resolve.
    existing = (await db.execute(
        select(VendorPackageMapping).where(
            VendorPackageMapping.ecosystem == lib.ecosystem.value,
            VendorPackageMapping.package_name == lib.name,
        )
    )).scalar_one_or_none()
    if existing:
        existing.vendor_id = vendor.id
    else:
        db.add(VendorPackageMapping(
            ecosystem=lib.ecosystem.value,
            package_name=lib.name,
            vendor_id=vendor.id,
            created_by_user_id=user.id,
        ))

    # Backfill all libraries with same (ecosystem, name) that had no vendor.
    await db.execute(
        update(Library).where(
            Library.ecosystem == lib.ecosystem,
            Library.name == lib.name,
            Library.vendor_id.is_(None),
        ).values(vendor_id=vendor.id)
    )

    await db.commit()
    await db.refresh(lib)
    return lib
```

- [ ] **Step 4: Run tests**

Run: `docker compose exec backend pytest tests/integration/test_libraries_api_vendor.py -v`
Expected: both pass.

- [ ] **Step 5: Commit**

```bash
git add backend/app/api/v1/libraries.py backend/tests/integration/test_libraries_api_vendor.py
git commit -m "api: libraries unmapped filter + map-vendor endpoint"
```

---

### Task 27: Teams CRUD endpoints

**Files:**
- Create: `backend/app/api/v1/teams.py`
- Modify: `backend/app/main.py`
- Test: `backend/tests/integration/test_teams_api.py`

- [ ] **Step 1: Write failing test**

Write `backend/tests/integration/test_teams_api.py`:

```python
import pytest


@pytest.mark.asyncio
async def test_create_and_list_team(client, admin_token):
    r = await client.post("/api/v1/teams",
                          json={"name": "Identity", "slug": "identity",
                                "slack_channel": "#sec-identity"},
                          cookies={"session": admin_token})
    assert r.status_code == 201, r.text

    r = await client.get("/api/v1/teams", cookies={"session": admin_token})
    assert r.status_code == 200
    assert any(t["slug"] == "identity" for t in r.json())


@pytest.mark.asyncio
async def test_patch_team(client, admin_token):
    r = await client.post("/api/v1/teams",
                          json={"name": "Payments", "slug": "payments"},
                          cookies={"session": admin_token})
    tid = r.json()["id"]
    r2 = await client.patch(f"/api/v1/teams/{tid}",
                           json={"jira_project_key": "PAY"},
                           cookies={"session": admin_token})
    assert r2.status_code == 200
    assert r2.json()["jira_project_key"] == "PAY"
```

- [ ] **Step 2: Run to verify failure**

Run: `docker compose exec backend pytest tests/integration/test_teams_api.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement**

Write `backend/app/api/v1/teams.py`:

```python
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.database import get_db
from app.auth.middleware import get_current_user, require_admin
from app.models.team import Team
from app.models.user import User
from app.schemas.team import TeamOut, TeamCreate, TeamPatch

router = APIRouter(prefix="/teams", tags=["teams"])


@router.get("", response_model=list[TeamOut])
async def list_teams(db: AsyncSession = Depends(get_db),
                     _: User = Depends(get_current_user)):
    result = await db.execute(select(Team).order_by(Team.name))
    return list(result.scalars().all())


@router.post("", response_model=TeamOut, status_code=status.HTTP_201_CREATED)
async def create_team(payload: TeamCreate,
                      db: AsyncSession = Depends(get_db),
                      _: User = Depends(require_admin)):
    t = Team(**payload.model_dump())
    db.add(t)
    try:
        await db.commit()
    except Exception:
        await db.rollback()
        raise HTTPException(status_code=400, detail="Team name or slug already exists")
    await db.refresh(t)
    return t


@router.patch("/{team_id}", response_model=TeamOut)
async def patch_team(team_id: int, patch: TeamPatch,
                     db: AsyncSession = Depends(get_db),
                     _: User = Depends(require_admin)):
    t = await db.get(Team, team_id)
    if not t:
        raise HTTPException(status_code=404, detail="Team not found")
    for k, v in patch.model_dump(exclude_unset=True).items():
        setattr(t, k, v)
    await db.commit()
    await db.refresh(t)
    return t
```

- [ ] **Step 4: Mount**

In `backend/app/main.py`, add alongside other v1 imports:

```python
from app.api.v1.teams import router as teams_router
```

In the `api_v1.include_router(...)` block:

```python
api_v1.include_router(teams_router)
```

- [ ] **Step 5: Run tests**

Run: `docker compose exec backend pytest tests/integration/test_teams_api.py -v`
Expected: both pass.

- [ ] **Step 6: Commit**

```bash
git add backend/app/api/v1/teams.py backend/app/main.py backend/tests/integration/test_teams_api.py
git commit -m "api: teams CRUD endpoints"
```

---

### Task 28: `GET /dashboard/supply-chain`

**Files:**
- Modify: `backend/app/api/v1/dashboard.py`
- Test: `backend/tests/integration/test_supply_chain_dashboard.py`

- [ ] **Step 1: Write failing test**

Write `backend/tests/integration/test_supply_chain_dashboard.py`:

```python
import pytest
from datetime import datetime
from app.models.asset import Asset, AssetType
from app.models.team import Team
from app.models.vendor import Vendor, VendorCriticality, BreachStatus
from app.models.library import Library, Ecosystem, LicenseType


@pytest.mark.asyncio
async def test_supply_chain_dashboard_shape(client, mysql_db, admin_token):
    t = Team(name="Identity", slug="identity", slack_channel="#sec-identity")
    mysql_db.add(t)
    await mysql_db.commit()
    await mysql_db.refresh(t)

    a1 = Asset(name="idp.example.com", type=AssetType.domain, team_id=t.id)
    a2 = Asset(name="www.example.com", type=AssetType.domain)
    mysql_db.add_all([a1, a2])
    await mysql_db.commit()
    await mysql_db.refresh(a1)
    await mysql_db.refresh(a2)

    okta = Vendor(name="Okta", slug="okta", criticality=VendorCriticality.tier_1,
                  breach_status=BreachStatus.active_incident,
                  breach_notes="session token exfiltration",
                  breach_disclosed_at=datetime.utcnow())
    aws = Vendor(name="AWS", slug="aws", criticality=VendorCriticality.tier_1)
    mysql_db.add_all([okta, aws])
    await mysql_db.commit()
    await mysql_db.refresh(okta)
    await mysql_db.refresh(aws)

    mysql_db.add_all([
        Library(asset_id=a1.id, name="okta-auth-js", ecosystem=Ecosystem.npm,
                license_type=LicenseType.mit, vendor_id=okta.id,
                is_actively_exploited=True),
        Library(asset_id=a2.id, name="boto3", ecosystem=Ecosystem.pypi,
                license_type=LicenseType.apache_2_0, vendor_id=aws.id),
    ])
    await mysql_db.commit()

    r = await client.get("/api/v1/dashboard/supply-chain",
                         cookies={"session": admin_token})
    assert r.status_code == 200
    body = r.json()

    # Incident banner populated with Okta's data.
    assert body["active_incident"] is not None
    assert body["active_incident"]["vendor_slug"] == "okta"
    assert body["active_incident"]["blast_radius_assets"] == 1
    assert body["active_incident"]["owning_team_slack"] == "#sec-identity"

    # Tier stats.
    assert body["tier_stats"]["tier_1_vendors"] == 2
    assert body["tier_stats"]["active_breaches"] == 1
    assert body["tier_stats"]["kev_matches"] == 1

    # Vendors list sorted with breached first.
    assert body["vendors"][0]["slug"] == "okta"

    # Matrix contains a row per vendor.
    assert {c["vendor_name"] for c in body["matrix"]} == {"Okta", "AWS"}
```

- [ ] **Step 2: Run to verify failure**

Run: `docker compose exec backend pytest tests/integration/test_supply_chain_dashboard.py -v`
Expected: FAIL.

- [ ] **Step 3: Add endpoint to `backend/app/api/v1/dashboard.py`**

Open the existing file and add (leaving all existing endpoints in place):

```python
from sqlalchemy import select, func, distinct, case
from app.models.vendor import Vendor, BreachStatus, VendorCriticality
from app.models.library import Library, LicenseType
from app.models.asset import Asset
from app.models.team import Team
from app.schemas.dashboard import (
    SupplyChainDashboard, IncidentBannerPayload, TierStats, VendorRow, MatrixCell,
)


@router.get("/supply-chain", response_model=SupplyChainDashboard)
async def supply_chain(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    # ---------- incident banner ----------
    incident_vendor = (await db.execute(
        select(Vendor).where(Vendor.breach_status == BreachStatus.active_incident)
        .limit(1)
    )).scalar_one_or_none()

    incident_payload = None
    if incident_vendor:
        asset_count = (await db.execute(
            select(func.count(distinct(Library.asset_id)))
            .where(Library.vendor_id == incident_vendor.id)
        )).scalar_one()
        team_count = (await db.execute(
            select(func.count(distinct(Asset.team_id)))
            .join(Library, Library.asset_id == Asset.id)
            .where(Library.vendor_id == incident_vendor.id, Asset.team_id.is_not(None))
        )).scalar_one()

        # Owning team = team that owns any asset using this vendor (first one we find).
        owning_team = (await db.execute(
            select(Team).join(Asset, Asset.team_id == Team.id)
            .join(Library, Library.asset_id == Asset.id)
            .where(Library.vendor_id == incident_vendor.id).limit(1)
        )).scalar_one_or_none()

        incident_payload = IncidentBannerPayload(
            vendor_slug=incident_vendor.slug,
            vendor_name=incident_vendor.name,
            title=incident_vendor.breach_notes,
            blast_radius_assets=int(asset_count),
            blast_radius_teams=int(team_count),
            disclosed_at=incident_vendor.breach_disclosed_at,
            owning_team_name=owning_team.name if owning_team else None,
            owning_team_slack=owning_team.slack_channel if owning_team else None,
        )

    # ---------- tier stats ----------
    tier_1 = (await db.execute(
        select(func.count()).where(Vendor.criticality == VendorCriticality.tier_1)
    )).scalar_one()
    active_breaches = (await db.execute(
        select(func.count()).where(Vendor.breach_status == BreachStatus.active_incident)
    )).scalar_one()
    kev_matches = (await db.execute(
        select(func.count()).where(Library.is_actively_exploited.is_(True))
    )).scalar_one()
    unowned = (await db.execute(
        select(func.count()).where(Library.vendor_id.is_(None))
    )).scalar_one()
    stats = TierStats(
        tier_1_vendors=int(tier_1),
        active_breaches=int(active_breaches),
        kev_matches=int(kev_matches),
        unowned_libraries=int(unowned),
    )

    # ---------- vendor rows + matrix cells ----------
    vendor_rows: list[VendorRow] = []
    matrix_cells: list[MatrixCell] = []

    order_case = case(
        (Vendor.breach_status == BreachStatus.active_incident, 0),
        (Vendor.breach_status == BreachStatus.disclosed, 1),
        else_=2,
    )
    vendors = (await db.execute(select(Vendor).order_by(order_case))).scalars().all()

    for v in vendors:
        a = (await db.execute(
            select(func.count(distinct(Library.asset_id))).where(Library.vendor_id == v.id)
        )).scalar_one()
        t = (await db.execute(
            select(func.count(distinct(Asset.team_id)))
            .join(Library, Library.asset_id == Asset.id)
            .where(Library.vendor_id == v.id, Asset.team_id.is_not(None))
        )).scalar_one()
        k = (await db.execute(
            select(func.count()).where(
                Library.vendor_id == v.id, Library.is_actively_exploited.is_(True),
            )
        )).scalar_one()
        has_eol = bool((await db.execute(
            select(func.count()).where(Library.vendor_id == v.id, Library.is_eol.is_(True))
        )).scalar_one())
        has_gpl = bool((await db.execute(
            select(func.count()).where(
                Library.vendor_id == v.id,
                Library.license_type.in_([LicenseType.gpl_2, LicenseType.gpl_3, LicenseType.agpl]),
            )
        )).scalar_one())

        vendor_rows.append(VendorRow(
            id=v.id, name=v.name, slug=v.slug,
            tier=v.criticality.value, breach_status=v.breach_status.value,
            blast_radius_assets=int(a), teams=int(t), kev_count=int(k),
        ))
        matrix_cells.append(MatrixCell(
            vendor_id=v.id, vendor_name=v.name, tier=v.criticality.value,
            has_breach=(v.breach_status != BreachStatus.none),
            kev_count=int(k), has_eol=has_eol, has_gpl=has_gpl,
            assets=int(a), teams=int(t),
        ))

    return SupplyChainDashboard(
        active_incident=incident_payload,
        tier_stats=stats,
        vendors=vendor_rows,
        matrix=matrix_cells,
    )
```

- [ ] **Step 4: Run tests**

Run: `docker compose exec backend pytest tests/integration/test_supply_chain_dashboard.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/app/api/v1/dashboard.py backend/tests/integration/test_supply_chain_dashboard.py
git commit -m "api: GET /dashboard/supply-chain payload"
```

---

## Phase 10 — Frontend

### Task 29: API clients (vendors, teams, supply-chain)

**Files:**
- Create: `frontend/src/api/vendors.ts`
- Create: `frontend/src/api/teams.ts`
- Create: `frontend/src/api/supplyChain.ts`

- [ ] **Step 1: Write `vendors.ts`**

Write `frontend/src/api/vendors.ts`:

```typescript
import axios from 'axios'

export type VendorCriticality = 'tier_1' | 'tier_2' | 'tier_3'
export type BreachStatus = 'none' | 'disclosed' | 'active_incident'

export interface Vendor {
  id: number
  name: string
  slug: string
  website: string | null
  criticality: VendorCriticality
  breach_status: BreachStatus
  breach_disclosed_at: string | null
  breach_notes: string | null
}

export interface VendorDetail extends Vendor {
  blast_radius_assets: number
  blast_radius_teams: number
  kev_matches: number
}

export interface PaginatedVendors {
  data: Vendor[]
  total: number
  page: number
  per_page: number
}

export interface UnmappedLibrary {
  id: number
  asset_id: number
  name: string
  ecosystem: string
  current_version: string | null
}

const base = '/api/v1'

export async function listVendors(params: {
  tier?: VendorCriticality
  breach_status?: BreachStatus
} = {}): Promise<PaginatedVendors> {
  const { data } = await axios.get(`${base}/vendors`, {
    params,
    withCredentials: true,
  })
  return data
}

export async function getVendor(id: number): Promise<VendorDetail> {
  const { data } = await axios.get(`${base}/vendors/${id}`, { withCredentials: true })
  return data
}

export async function patchVendor(
  id: number,
  patch: Partial<Pick<Vendor, 'criticality' | 'breach_status' | 'breach_notes' | 'website'>>,
): Promise<Vendor> {
  const { data } = await axios.patch(`${base}/vendors/${id}`, patch, { withCredentials: true })
  return data
}

export async function listUnmappedLibraries(): Promise<UnmappedLibrary[]> {
  const { data } = await axios.get(`${base}/libraries`, {
    params: { unmapped: true, per_page: 200 },
    withCredentials: true,
  })
  return data.data
}

export async function mapLibraryVendor(libraryId: number, vendorId: number): Promise<void> {
  await axios.post(
    `${base}/libraries/${libraryId}/map-vendor`,
    { vendor_id: vendorId },
    { withCredentials: true },
  )
}
```

- [ ] **Step 2: Write `teams.ts`**

Write `frontend/src/api/teams.ts`:

```typescript
import axios from 'axios'

export interface Team {
  id: number
  name: string
  slug: string
  slack_channel: string | null
  jira_project_key: string | null
  contact_email: string | null
}

export async function listTeams(): Promise<Team[]> {
  const { data } = await axios.get('/api/v1/teams', { withCredentials: true })
  return data
}

export async function createTeam(payload: Omit<Team, 'id'>): Promise<Team> {
  const { data } = await axios.post('/api/v1/teams', payload, { withCredentials: true })
  return data
}

export async function patchTeam(id: number, patch: Partial<Omit<Team, 'id' | 'slug'>>): Promise<Team> {
  const { data } = await axios.patch(`/api/v1/teams/${id}`, patch, { withCredentials: true })
  return data
}
```

- [ ] **Step 3: Write `supplyChain.ts`**

Write `frontend/src/api/supplyChain.ts`:

```typescript
import axios from 'axios'

export interface IncidentBanner {
  vendor_slug: string
  vendor_name: string
  title: string | null
  blast_radius_assets: number
  blast_radius_teams: number
  disclosed_at: string | null
  owning_team_name: string | null
  owning_team_slack: string | null
}

export interface TierStats {
  tier_1_vendors: number
  active_breaches: number
  kev_matches: number
  unowned_libraries: number
}

export interface VendorRow {
  id: number
  name: string
  slug: string
  tier: string
  breach_status: string
  blast_radius_assets: number
  teams: number
  kev_count: number
}

export interface MatrixCell {
  vendor_id: number
  vendor_name: string
  tier: string
  has_breach: boolean
  kev_count: number
  has_eol: boolean
  has_gpl: boolean
  assets: number
  teams: number
}

export interface SupplyChainDashboard {
  active_incident: IncidentBanner | null
  tier_stats: TierStats
  vendors: VendorRow[]
  matrix: MatrixCell[]
}

export async function getSupplyChainDashboard(): Promise<SupplyChainDashboard> {
  const { data } = await axios.get('/api/v1/dashboard/supply-chain', { withCredentials: true })
  return data
}
```

- [ ] **Step 4: Commit**

```bash
git add frontend/src/api/vendors.ts frontend/src/api/teams.ts frontend/src/api/supplyChain.ts
git commit -m "frontend: api clients for vendors, teams, supply-chain"
```

---

### Task 30: VendorChip component

**Files:**
- Create: `frontend/src/components/vendors/VendorChip.tsx`

- [ ] **Step 1: Write the component**

Write `frontend/src/components/vendors/VendorChip.tsx`:

```typescript
interface ChipProps {
  variant: 'tier_1' | 'tier_2' | 'tier_3' | 'breached' | 'disclosed' | 'ok' | 'eol' | 'gpl' | 'kev'
  children: React.ReactNode
}

const STYLES: Record<ChipProps['variant'], string> = {
  tier_1:    'bg-rose-950 text-rose-300',
  tier_2:    'bg-amber-900 text-amber-300',
  tier_3:    'bg-blue-900 text-blue-300',
  breached:  'bg-red-600 text-white font-bold',
  disclosed: 'bg-amber-700 text-amber-100',
  ok:        'bg-emerald-950 text-emerald-300',
  eol:       'bg-amber-800 text-amber-200 font-bold',
  gpl:       'bg-amber-700 text-white font-bold',
  kev:       'bg-rose-950 text-rose-300',
}

export function VendorChip({ variant, children }: ChipProps) {
  return (
    <span className={`inline-block px-2 py-0.5 rounded text-[11px] ${STYLES[variant]}`}>
      {children}
    </span>
  )
}
```

- [ ] **Step 2: Commit**

```bash
git add frontend/src/components/vendors/VendorChip.tsx
git commit -m "frontend: VendorChip component"
```

---

### Task 31: IncidentBanner component

**Files:**
- Create: `frontend/src/components/vendors/IncidentBanner.tsx`

- [ ] **Step 1: Write**

Write `frontend/src/components/vendors/IncidentBanner.tsx`:

```typescript
import { IncidentBanner as BannerPayload } from '../../api/supplyChain'

interface Props {
  banner: BannerPayload
}

export function IncidentBanner({ banner }: Props) {
  return (
    <div className="bg-red-950 border-2 border-red-400 rounded-lg p-4 mb-4">
      <div className="flex items-center gap-3">
        <span className="bg-red-300 text-red-900 font-black px-2.5 py-1 rounded text-[11px] tracking-widest animate-pulse">
          ● LIVE INCIDENT
        </span>
        <div className="text-lg font-bold text-white">
          {banner.vendor_name} — {banner.title ?? 'Active incident'}
        </div>
      </div>
      <div className="mt-2.5 flex gap-6 text-[13px] text-red-200">
        <div><span className="font-semibold">Blast radius:</span> {banner.blast_radius_assets} assets · {banner.blast_radius_teams} teams</div>
        {banner.disclosed_at && (
          <div><span className="font-semibold">Disclosed:</span> {new Date(banner.disclosed_at).toLocaleString()}</div>
        )}
        {banner.owning_team_slack && (
          <div>
            <span className="font-semibold">Owner:</span> {banner.owning_team_slack}
            {banner.owning_team_name && ` · ${banner.owning_team_name} team`}
          </div>
        )}
      </div>
    </div>
  )
}
```

- [ ] **Step 2: Commit**

```bash
git add frontend/src/components/vendors/IncidentBanner.tsx
git commit -m "frontend: IncidentBanner component"
```

---

### Task 32: TierStatCards

**Files:**
- Create: `frontend/src/components/vendors/TierStatCards.tsx`

- [ ] **Step 1: Write**

Write `frontend/src/components/vendors/TierStatCards.tsx`:

```typescript
import { TierStats } from '../../api/supplyChain'

interface Props {
  stats: TierStats
}

interface Card {
  label: string
  value: number
  accent: string
}

export function TierStatCards({ stats }: Props) {
  const cards: Card[] = [
    { label: 'Tier-1 Vendors',     value: stats.tier_1_vendors,     accent: 'text-slate-100' },
    { label: 'Active Breaches',    value: stats.active_breaches,    accent: 'text-red-300' },
    { label: 'KEV Matches',        value: stats.kev_matches,        accent: 'text-amber-300' },
    { label: 'Unowned Libraries',  value: stats.unowned_libraries,  accent: 'text-amber-300' },
  ]
  return (
    <div className="grid grid-cols-4 gap-3 mb-4">
      {cards.map(c => (
        <div key={c.label} className="bg-slate-900 border border-slate-800 rounded p-3">
          <div className="text-[11px] uppercase text-slate-400">{c.label}</div>
          <div className={`text-2xl font-bold mt-1 ${c.accent}`}>{c.value}</div>
        </div>
      ))}
    </div>
  )
}
```

- [ ] **Step 2: Commit**

```bash
git add frontend/src/components/vendors/TierStatCards.tsx
git commit -m "frontend: TierStatCards"
```

---

### Task 33: VendorTable

**Files:**
- Create: `frontend/src/components/vendors/VendorTable.tsx`
- Test: `frontend/src/components/vendors/VendorTable.test.tsx`

- [ ] **Step 1: Write failing test**

Write `frontend/src/components/vendors/VendorTable.test.tsx`:

```typescript
import { render, screen } from '@testing-library/react'
import { describe, it, expect } from 'vitest'
import { VendorTable } from './VendorTable'

describe('VendorTable', () => {
  it('renders a row per vendor with blast radius and KEV count', () => {
    render(
      <VendorTable
        rows={[
          { id: 1, name: 'Okta', slug: 'okta', tier: 'tier_1',
            breach_status: 'active_incident', blast_radius_assets: 47,
            teams: 12, kev_count: 3 },
        ]}
      />,
    )
    expect(screen.getByText('Okta')).toBeInTheDocument()
    expect(screen.getByText('47 assets')).toBeInTheDocument()
    expect(screen.getByText('BREACHED')).toBeInTheDocument()
  })
})
```

- [ ] **Step 2: Run to verify failure**

Run: `docker compose exec frontend npm test -- VendorTable`
Expected: FAIL.

- [ ] **Step 3: Write the component**

Write `frontend/src/components/vendors/VendorTable.tsx`:

```typescript
import { VendorRow } from '../../api/supplyChain'
import { VendorChip } from './VendorChip'

interface Props {
  rows: VendorRow[]
}

export function VendorTable({ rows }: Props) {
  return (
    <div className="bg-slate-900 border border-slate-800 rounded">
      <div className="grid grid-cols-[2fr_1fr_1fr_1.5fr_1fr_1fr] px-3.5 py-2.5 text-[11px] uppercase text-slate-400 border-b border-slate-800">
        <div>Vendor</div><div>Tier</div><div>Status</div><div>Blast Radius</div><div>Teams</div><div>KEV</div>
      </div>
      {rows.map(v => (
        <div key={v.id} className="grid grid-cols-[2fr_1fr_1fr_1.5fr_1fr_1fr] px-3.5 py-3 border-b border-slate-800 items-center last:border-b-0">
          <div className="font-semibold">{v.name}</div>
          <div><VendorChip variant={v.tier as 'tier_1' | 'tier_2' | 'tier_3'}>{v.tier.replace('_', ' ').toUpperCase()}</VendorChip></div>
          <div>
            {v.breach_status === 'active_incident' ? <VendorChip variant="breached">BREACHED</VendorChip>
              : v.breach_status === 'disclosed' ? <VendorChip variant="disclosed">DISCLOSED</VendorChip>
              : <VendorChip variant="ok">OK</VendorChip>}
          </div>
          <div>{v.blast_radius_assets} assets</div>
          <div>{v.teams}</div>
          <div className={v.kev_count > 0 ? 'text-red-300' : ''}>{v.kev_count}</div>
        </div>
      ))}
    </div>
  )
}
```

- [ ] **Step 4: Run tests**

Run: `docker compose exec frontend npm test -- VendorTable`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add frontend/src/components/vendors/VendorTable.tsx frontend/src/components/vendors/VendorTable.test.tsx
git commit -m "frontend: VendorTable component + unit test"
```

---

### Task 34: RiskMatrix

**Files:**
- Create: `frontend/src/components/vendors/RiskMatrix.tsx`
- Test: `frontend/src/components/vendors/RiskMatrix.test.tsx`

- [ ] **Step 1: Write failing test**

Write `frontend/src/components/vendors/RiskMatrix.test.tsx`:

```typescript
import { render, screen } from '@testing-library/react'
import { describe, it, expect } from 'vitest'
import { RiskMatrix } from './RiskMatrix'

describe('RiskMatrix', () => {
  it('marks a vendor with active breach', () => {
    render(
      <RiskMatrix
        cells={[
          { vendor_id: 1, vendor_name: 'Okta', tier: 'tier_1',
            has_breach: true, kev_count: 3, has_eol: false, has_gpl: false,
            assets: 47, teams: 12 },
        ]}
      />,
    )
    expect(screen.getByText('Okta')).toBeInTheDocument()
    expect(screen.getByText('ACTIVE')).toBeInTheDocument()
    expect(screen.getByText('47')).toBeInTheDocument()
  })
})
```

- [ ] **Step 2: Run to verify failure**

Run: `docker compose exec frontend npm test -- RiskMatrix`
Expected: FAIL.

- [ ] **Step 3: Implement**

Write `frontend/src/components/vendors/RiskMatrix.tsx`:

```typescript
import { MatrixCell } from '../../api/supplyChain'
import { VendorChip } from './VendorChip'

interface Props {
  cells: MatrixCell[]
}

function Heat({ label, tone }: { label: string; tone: 'red' | 'amber' | 'green' | 'neutral' }) {
  const styles = {
    red:     'bg-red-700 text-white font-bold',
    amber:   'bg-amber-700 text-white font-bold',
    green:   'bg-emerald-950 text-emerald-300',
    neutral: 'bg-slate-800 text-slate-400',
  }[tone]
  return (
    <div className={`h-6 rounded flex items-center justify-center text-[11px] ${styles}`}>
      {label}
    </div>
  )
}

export function RiskMatrix({ cells }: Props) {
  return (
    <div className="bg-slate-900 border border-slate-800 rounded overflow-hidden">
      <div className="grid grid-cols-[2fr_1fr_1fr_1fr_1fr_1fr_1fr] px-3.5 py-2.5 text-[10px] uppercase text-slate-400 border-b border-slate-800">
        <div>Vendor</div><div>Breach</div><div>KEV</div><div>EOL</div><div>GPL</div><div>Assets</div><div>Teams</div>
      </div>
      {cells.map(c => (
        <div key={c.vendor_id} className="grid grid-cols-[2fr_1fr_1fr_1fr_1fr_1fr_1fr] px-3.5 py-3 border-b border-slate-800 items-center last:border-b-0">
          <div className="font-semibold">
            {c.vendor_name} <VendorChip variant={c.tier as 'tier_1' | 'tier_2' | 'tier_3'}>{c.tier.replace('_', ' ').toUpperCase()}</VendorChip>
          </div>
          <Heat label={c.has_breach ? 'ACTIVE' : 'OK'} tone={c.has_breach ? 'red' : 'green'} />
          <Heat label={c.kev_count ? String(c.kev_count) : '0'} tone={c.kev_count ? 'red' : 'green'} />
          <Heat label={c.has_eol ? 'YES' : 'OK'} tone={c.has_eol ? 'amber' : 'green'} />
          <Heat label={c.has_gpl ? 'GPL' : 'OK'} tone={c.has_gpl ? 'amber' : 'green'} />
          <div className="font-bold">{c.assets}</div>
          <div>{c.teams}</div>
        </div>
      ))}
    </div>
  )
}
```

- [ ] **Step 4: Run tests**

Run: `docker compose exec frontend npm test -- RiskMatrix`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add frontend/src/components/vendors/RiskMatrix.tsx frontend/src/components/vendors/RiskMatrix.test.tsx
git commit -m "frontend: RiskMatrix component + unit test"
```

---

### Task 35: UnmappedDrawer

**Files:**
- Create: `frontend/src/components/vendors/UnmappedDrawer.tsx`

- [ ] **Step 1: Implement**

Write `frontend/src/components/vendors/UnmappedDrawer.tsx`:

```typescript
import { useEffect, useState } from 'react'
import {
  listUnmappedLibraries, mapLibraryVendor, listVendors,
  UnmappedLibrary, Vendor,
} from '../../api/vendors'

interface Props {
  open: boolean
  onClose: () => void
  onMapped: () => void
}

export function UnmappedDrawer({ open, onClose, onMapped }: Props) {
  const [libs, setLibs] = useState<UnmappedLibrary[]>([])
  const [vendors, setVendors] = useState<Vendor[]>([])
  const [loading, setLoading] = useState(false)

  useEffect(() => {
    if (!open) return
    setLoading(true)
    Promise.all([listUnmappedLibraries(), listVendors()])
      .then(([l, v]) => { setLibs(l); setVendors(v.data) })
      .finally(() => setLoading(false))
  }, [open])

  async function handleMap(libId: number, vendorId: number) {
    await mapLibraryVendor(libId, vendorId)
    setLibs(libs.filter(l => l.id !== libId))
    onMapped()
  }

  if (!open) return null
  return (
    <div className="fixed inset-0 z-40 flex">
      <div className="flex-1 bg-black/60" onClick={onClose} />
      <div className="w-[520px] bg-slate-950 border-l border-slate-800 p-5 overflow-y-auto">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-lg font-bold">Unmapped Libraries</h2>
          <button onClick={onClose} className="text-slate-400 hover:text-slate-200">✕</button>
        </div>
        {loading ? <p className="text-slate-400">Loading…</p>
          : libs.length === 0 ? <p className="text-slate-400">All libraries mapped.</p>
          : (
            <ul className="space-y-2">
              {libs.map(l => (
                <li key={l.id} className="bg-slate-900 rounded p-3 border border-slate-800">
                  <div className="font-semibold">{l.name}</div>
                  <div className="text-xs text-slate-400 mb-2">{l.ecosystem} · {l.current_version ?? 'no version'}</div>
                  <select
                    defaultValue=""
                    className="w-full bg-slate-800 text-slate-100 text-sm rounded px-2 py-1"
                    onChange={e => {
                      const vid = Number(e.target.value)
                      if (vid) handleMap(l.id, vid)
                    }}
                  >
                    <option value="">Map to vendor…</option>
                    {vendors.map(v => <option key={v.id} value={v.id}>{v.name}</option>)}
                  </select>
                </li>
              ))}
            </ul>
          )}
      </div>
    </div>
  )
}
```

- [ ] **Step 2: Commit**

```bash
git add frontend/src/components/vendors/UnmappedDrawer.tsx
git commit -m "frontend: UnmappedDrawer with inline map-vendor action"
```

---

### Task 36: Vendors page + route + sidebar

**Files:**
- Create: `frontend/src/pages/Vendors.tsx`
- Modify: `frontend/src/App.tsx`
- Modify: `frontend/src/components/Sidebar.tsx`

- [ ] **Step 1: Write the page**

Write `frontend/src/pages/Vendors.tsx`:

```typescript
import { useEffect, useState } from 'react'
import { getSupplyChainDashboard, SupplyChainDashboard } from '../api/supplyChain'
import { IncidentBanner } from '../components/vendors/IncidentBanner'
import { TierStatCards } from '../components/vendors/TierStatCards'
import { VendorTable } from '../components/vendors/VendorTable'
import { RiskMatrix } from '../components/vendors/RiskMatrix'
import { UnmappedDrawer } from '../components/vendors/UnmappedDrawer'

export function Vendors() {
  const [data, setData] = useState<SupplyChainDashboard | null>(null)
  const [drawerOpen, setDrawerOpen] = useState(false)

  const refresh = () => getSupplyChainDashboard().then(setData)
  useEffect(() => { refresh() }, [])

  if (!data) return <div className="p-6 text-slate-400">Loading supply chain…</div>

  return (
    <div className="p-6 space-y-8">
      <header className="flex items-center justify-between">
        <h1 className="text-xl font-bold">Vendors / Supply Chain</h1>
        <button
          onClick={() => setDrawerOpen(true)}
          className="bg-slate-800 hover:bg-slate-700 text-slate-100 text-sm px-3 py-1.5 rounded"
        >
          Unmapped ({data.tier_stats.unowned_libraries})
        </button>
      </header>

      <section>
        <h2 className="uppercase text-xs text-slate-400 mb-2">Breach-First Triage</h2>
        {data.active_incident && <IncidentBanner banner={data.active_incident} />}
        <TierStatCards stats={data.tier_stats} />
        <VendorTable rows={data.vendors} />
      </section>

      <section>
        <h2 className="uppercase text-xs text-slate-400 mb-2">Risk Matrix</h2>
        <RiskMatrix cells={data.matrix} />
      </section>

      <UnmappedDrawer
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        onMapped={refresh}
      />
    </div>
  )
}
```

- [ ] **Step 2: Add route in `App.tsx`**

Open `frontend/src/App.tsx`. Add import after the other page imports:

```typescript
import { Vendors } from './pages/Vendors'
```

Inside the protected Route block, add a new child:

```tsx
<Route path="vendors" element={<Vendors />} />
```

- [ ] **Step 3: Add Sidebar link**

Open `frontend/src/components/Sidebar.tsx`. Find the nav-links array (or equivalent JSX). Add a new entry between Dashboard and Assets:

```tsx
{ to: '/vendors', label: 'Vendors' },
```

If the sidebar uses inline JSX instead of an array, add:

```tsx
<NavLink to="/vendors" className={navClass}>Vendors</NavLink>
```

matching the existing pattern.

- [ ] **Step 4: Smoke-test in the browser**

Run: (backend and frontend already up from earlier tasks)
```
docker compose up -d
```
Open `http://localhost:5173/vendors`. Expected: page loads, shows stat cards, vendor table, matrix. If a vendor has `breach_status = active_incident`, banner flashes at top.

- [ ] **Step 5: Commit**

```bash
git add frontend/src/pages/Vendors.tsx frontend/src/App.tsx frontend/src/components/Sidebar.tsx
git commit -m "frontend: Vendors page with Zone 1 + Zone 2 + unmapped drawer"
```

---

## Phase 11 — End-to-end verification

### Task 37: Manual QA pass

**Files:** none (verification only)

- [ ] **Step 1: Run full test suite**

Run: `docker compose exec backend pytest -v`
Expected: all tests pass (both `tests/` and `tests/integration/`).

- [ ] **Step 2: Frontend test suite**

Run: `docker compose exec frontend npm test`
Expected: all tests pass.

- [ ] **Step 3: Trigger a scan end-to-end against a real repo**

Run: (after adding an asset via API or UI)
```
docker compose exec backend python -c "from workers.scans import run_sca_scan; run_sca_scan(1)"
```
Expected: task completes without error; new libraries appear on the Vendors page.

- [ ] **Step 4: Verify incident banner behavior**

Manually set a vendor's `breach_status = active_incident` via:

```
curl -X PATCH http://localhost:8000/api/v1/vendors/<id> \
  -H "Content-Type: application/json" \
  -b "session=<dev-session-cookie>" \
  -d '{"breach_status": "active_incident", "breach_notes": "test"}'
```

Reload `/vendors`. Expected: incident banner renders.

- [ ] **Step 5: Unmapped drawer flow**

Open drawer → pick an unmapped library → select a vendor → library vanishes from drawer → reload shows it mapped on the vendor detail page.

- [ ] **Step 6: Commit final state**

No code changes — just confirm clean tree:

```bash
git status
# should show "nothing to commit"
```

---

## Spec Coverage Check

- **§2.1 vendors** — Tasks 4, 7
- **§2.2 vendor_package_mappings** — Tasks 4, 7
- **§2.3 teams** — Tasks 5, 7
- **§2.4 assets.team_id** — Tasks 5, 7
- **§2.5 library expansion** — Tasks 6, 7, 10
- **§3.1 Syft required** — Task 2 (Dockerfile), Task 22
- **§3.2 three-tier resolver + conflict logging** — Task 14
- **§3.3 vendor map DB-as-truth + YAML seed** — Tasks 15, 16, 17, 18
- **§3.4 KEV + EOL caches out-of-band** — Tasks 19, 20, 21
- **§3.5 run_sca_scan worker** — Task 23
- **§4 UI Zone 1 + Zone 2 + unmapped drawer** — Tasks 30–36
- **§5 API endpoints** — Tasks 24, 25, 26, 27, 28
- **§6 migrations** — Task 7
- **§7 testing (real MySQL)** — Task 3 integration fixture, used throughout

All spec sections have tasks.
