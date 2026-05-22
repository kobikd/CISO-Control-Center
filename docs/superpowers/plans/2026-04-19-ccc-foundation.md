# CCC Foundation Layer Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Scaffold the complete CCC foundation: monorepo structure, MySQL schema, FastAPI REST skeleton, Celery workers, OAuth2 auth, and React frontend shell.

**Architecture:** Python FastAPI backend with SQLAlchemy 2.x async ORM + MySQL 8, Celery workers with Redis broker, React 18 + Vite + TypeScript frontend. All services containerised with Docker Compose. Auth via OAuth2 (Google/Microsoft) with HttpOnly session cookies.

**Tech Stack:** Python 3.12, FastAPI, SQLAlchemy 2.x, Alembic, Celery, Redis, MySQL 8, asyncmy, authlib, httpx, React 18, Vite, TypeScript, Tailwind CSS, Axios, Vitest

---

## File Map

### Backend
| File | Responsibility |
|---|---|
| `backend/app/main.py` | FastAPI app factory, router mounting, CORS |
| `backend/app/config.py` | App settings via pydantic-settings |
| `backend/app/database.py` | Async SQLAlchemy engine, session factory, Base |
| `backend/app/models/user.py` | User + Session ORM models |
| `backend/app/models/asset.py` | Asset + ScanJob ORM models |
| `backend/app/models/vulnerability.py` | Vulnerability ORM model |
| `backend/app/models/library.py` | Library ORM model |
| `backend/app/models/intel.py` | IntelAlert ORM model |
| `backend/app/schemas/asset.py` | Asset Pydantic request/response schemas |
| `backend/app/schemas/vulnerability.py` | Vulnerability schemas |
| `backend/app/schemas/library.py` | Library schemas |
| `backend/app/schemas/intel.py` | IntelAlert schemas |
| `backend/app/schemas/user.py` | User schemas |
| `backend/app/auth/session.py` | Token generation, SHA-256 hashing, TTL logic |
| `backend/app/auth/middleware.py` | `get_current_user` FastAPI dependency |
| `backend/app/auth/router.py` | /auth/login, /auth/callback, /auth/logout, /auth/me |
| `backend/app/api/v1/assets.py` | Asset CRUD + scan-trigger endpoints |
| `backend/app/api/v1/vulnerabilities.py` | Vulnerability list/detail/status endpoints |
| `backend/app/api/v1/libraries.py` | Library list/detail endpoints |
| `backend/app/api/v1/intel.py` | Intel alerts + sources endpoints |
| `backend/app/api/v1/dashboard.py` | Summary + recent-activity endpoints |
| `backend/app/api/v1/settings.py` | Settings get/patch endpoints |
| `backend/workers/celery_app.py` | Celery factory, Redis config, beat schedule |
| `backend/workers/scans.py` | Stub tasks: run_vuln_scan, run_sca_scan, run_ssl_check |
| `backend/workers/intel_tasks.py` | Stub tasks: fetch_intel_feeds, send_notifications |
| `backend/tests/conftest.py` | pytest fixtures: in-memory DB, test client, seeded user |
| `backend/tests/test_auth.py` | Session middleware + /auth/me tests |
| `backend/tests/test_assets.py` | Asset CRUD API tests |
| `backend/tests/test_vulnerabilities.py` | Vulnerability API tests |
| `backend/tests/test_libraries.py` | Library API tests |
| `backend/tests/test_dashboard.py` | Dashboard summary test |

### Frontend
| File | Responsibility |
|---|---|
| `frontend/src/main.tsx` | React entry point, BrowserRouter, AuthProvider |
| `frontend/src/App.tsx` | Route definitions + auth guard |
| `frontend/src/context/AuthContext.tsx` | Current user state, bootstraps from /auth/me |
| `frontend/src/api/client.ts` | Axios instance with `withCredentials: true` |
| `frontend/src/api/auth.ts` | getMe(), logout() |
| `frontend/src/api/assets.ts` | listAssets(), getAsset(), createAsset(), updateAsset(), deleteAsset(), triggerScan() |
| `frontend/src/api/vulnerabilities.ts` | listVulnerabilities(), getVulnerability(), updateVulnerabilityStatus() |
| `frontend/src/api/libraries.ts` | listLibraries(), getLibrary() |
| `frontend/src/api/intel.ts` | listAlerts(), getAlert() |
| `frontend/src/api/dashboard.ts` | getSummary(), getRecentActivity() |
| `frontend/src/components/Layout.tsx` | Three-zone shell: sidebar + outlet |
| `frontend/src/components/Sidebar.tsx` | Logo, nav links with badge counters, user avatar |
| `frontend/src/components/StatusBadge.tsx` | Severity/status coloured pill |
| `frontend/src/pages/Login.tsx` | Google + Microsoft OAuth2 login buttons |
| `frontend/src/pages/Dashboard.tsx` | Security score + recent activity (skeleton) |
| `frontend/src/pages/Assets.tsx` | Asset list pane + detail pane (skeleton) |
| `frontend/src/pages/Dependencies.tsx` | Library list skeleton |
| `frontend/src/pages/Intel.tsx` | Intel alerts feed skeleton |
| `frontend/src/pages/Settings.tsx` | Settings form skeleton |

### Root
| File | Responsibility |
|---|---|
| `docker-compose.yml` | MySQL 8, Redis, backend API, celery-worker, frontend |
| `.env.example` | All required env vars with descriptions |
| `.gitignore` | Python, Node, .env, .superpowers |

---

## Task 1: Project Scaffold

**Files:**
- Create: `docker-compose.yml`
- Create: `.env.example`
- Create: `.gitignore`
- Create: `backend/requirements.txt`
- Create: `backend/requirements-test.txt`
- Create: `backend/Dockerfile`
- Create: `frontend/package.json`
- Create: `frontend/Dockerfile`

- [ ] **Step 1: Create root `.gitignore`**

```
# Python
__pycache__/
*.pyc
.venv/
*.egg-info/

# Node
node_modules/
frontend/dist/

# Env
.env

# Project
.superpowers/
```

- [ ] **Step 2: Create `.env.example`**

```ini
# Database
DATABASE_URL=mysql+asyncmy://ccc:ccc@localhost:3306/ccc
SECRET_KEY=change-me-to-a-random-64-char-string

# Redis
REDIS_URL=redis://localhost:6379/0

# OAuth2 — Google
GOOGLE_CLIENT_ID=
GOOGLE_CLIENT_SECRET=

# OAuth2 — Microsoft
MICROSOFT_CLIENT_ID=
MICROSOFT_CLIENT_SECRET=

# Base URL used in OAuth2 redirect URIs
OAUTH_REDIRECT_BASE=http://localhost:8000

# Session TTL in hours
SESSION_TTL_HOURS=24
```

- [ ] **Step 3: Create `backend/requirements.txt`**

```
fastapi>=0.111.0
uvicorn[standard]>=0.29.0
sqlalchemy>=2.0.0
asyncmy>=0.2.9
alembic>=1.13.0
pydantic>=2.7.0
pydantic-settings>=2.3.0
authlib>=1.3.1
httpx>=0.27.0
redis>=5.0.0
celery[redis]>=5.4.0
python-multipart>=0.0.9
itsdangerous>=2.2.0
```

- [ ] **Step 4: Create `backend/requirements-test.txt`**

```
pytest>=8.2.0
pytest-asyncio>=0.23.0
aiosqlite>=0.20.0
```

- [ ] **Step 5: Create `backend/Dockerfile`**

```dockerfile
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--reload"]
```

- [ ] **Step 6: Create `frontend/package.json`**

```json
{
  "name": "ccc-frontend",
  "version": "0.1.0",
  "type": "module",
  "scripts": {
    "dev": "vite",
    "build": "tsc && vite build",
    "test": "vitest run",
    "test:watch": "vitest"
  },
  "dependencies": {
    "axios": "^1.7.0",
    "react": "^18.3.0",
    "react-dom": "^18.3.0",
    "react-router-dom": "^6.23.0"
  },
  "devDependencies": {
    "@testing-library/jest-dom": "^6.4.0",
    "@testing-library/react": "^15.0.0",
    "@testing-library/user-event": "^14.5.0",
    "@types/react": "^18.3.0",
    "@types/react-dom": "^18.3.0",
    "@vitejs/plugin-react": "^4.3.0",
    "autoprefixer": "^10.4.0",
    "jsdom": "^24.0.0",
    "postcss": "^8.4.0",
    "tailwindcss": "^3.4.0",
    "typescript": "^5.4.0",
    "vite": "^5.2.0",
    "vitest": "^1.6.0"
  }
}
```

- [ ] **Step 7: Create `frontend/Dockerfile`**

```dockerfile
FROM node:20-alpine
WORKDIR /app
COPY package.json .
RUN npm install
COPY . .
CMD ["npm", "run", "dev", "--", "--host"]
```

- [ ] **Step 8: Create `docker-compose.yml`**

```yaml
services:
  mysql:
    image: mysql:8.0
    environment:
      MYSQL_ROOT_PASSWORD: root
      MYSQL_DATABASE: ccc
      MYSQL_USER: ccc
      MYSQL_PASSWORD: ccc
    ports:
      - "3306:3306"
    volumes:
      - mysql_data:/var/lib/mysql

  redis:
    image: redis:7-alpine
    ports:
      - "6379:6379"

  backend:
    build: ./backend
    env_file: .env
    ports:
      - "8000:8000"
    depends_on:
      - mysql
      - redis
    volumes:
      - ./backend:/app

  celery-worker:
    build: ./backend
    command: celery -A workers.celery_app worker -Q scans,intel -l info
    env_file: .env
    depends_on:
      - mysql
      - redis
    volumes:
      - ./backend:/app

  celery-beat:
    build: ./backend
    command: celery -A workers.celery_app beat -l info
    env_file: .env
    depends_on:
      - mysql
      - redis
    volumes:
      - ./backend:/app

  frontend:
    build: ./frontend
    ports:
      - "5173:5173"
    volumes:
      - ./frontend:/app
      - /app/node_modules

volumes:
  mysql_data:
```

- [ ] **Step 9: Verify Docker Compose starts cleanly**

```bash
cp .env.example .env
# Edit .env: set SECRET_KEY to any 64-char string for now
docker compose up mysql redis -d
docker compose ps
```

Expected: mysql and redis show `running`.

- [ ] **Step 10: Commit**

```bash
git init
git add .gitignore .env.example docker-compose.yml backend/requirements.txt backend/requirements-test.txt backend/Dockerfile frontend/package.json frontend/Dockerfile
git commit -m "chore: project scaffold with Docker Compose"
```

---

## Task 2: Backend Config + Database Session

**Files:**
- Create: `backend/app/__init__.py`
- Create: `backend/app/config.py`
- Create: `backend/app/database.py`

- [ ] **Step 1: Create `backend/app/__init__.py`** (empty)

```python
```

- [ ] **Step 2: Create `backend/app/config.py`**

```python
from functools import lru_cache
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    database_url: str = "mysql+asyncmy://ccc:ccc@localhost:3306/ccc"
    redis_url: str = "redis://localhost:6379/0"
    secret_key: str = "dev-secret-change-me"
    google_client_id: str = ""
    google_client_secret: str = ""
    microsoft_client_id: str = ""
    microsoft_client_secret: str = ""
    oauth_redirect_base: str = "http://localhost:8000"
    session_ttl_hours: int = 24

    model_config = {"env_file": ".env"}


@lru_cache
def get_settings() -> Settings:
    return Settings()
```

- [ ] **Step 3: Create `backend/app/database.py`**

```python
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from sqlalchemy.orm import DeclarativeBase
from app.config import get_settings


class Base(DeclarativeBase):
    pass


def make_engine(url: str):
    return create_async_engine(url, echo=False)


def make_session_factory(engine):
    return async_sessionmaker(engine, expire_on_commit=False)


_engine = make_engine(get_settings().database_url)
AsyncSessionLocal = make_session_factory(_engine)


async def get_db() -> AsyncSession:
    async with AsyncSessionLocal() as session:
        yield session
```

- [ ] **Step 4: Verify imports work**

```bash
cd backend
python -c "from app.config import get_settings; from app.database import Base; print('OK')"
```

Expected: `OK`

- [ ] **Step 5: Commit**

```bash
git add backend/app/
git commit -m "feat: backend config and async database session"
```

---

## Task 3: SQLAlchemy ORM Models

**Files:**
- Create: `backend/app/models/__init__.py`
- Create: `backend/app/models/user.py`
- Create: `backend/app/models/asset.py`
- Create: `backend/app/models/vulnerability.py`
- Create: `backend/app/models/library.py`
- Create: `backend/app/models/intel.py`

- [ ] **Step 1: Create `backend/app/models/__init__.py`**

```python
from app.models.user import User, Session as UserSession
from app.models.asset import Asset, ScanJob
from app.models.vulnerability import Vulnerability
from app.models.library import Library
from app.models.intel import IntelAlert

__all__ = ["User", "UserSession", "Asset", "ScanJob", "Vulnerability", "Library", "IntelAlert"]
```

- [ ] **Step 2: Create `backend/app/models/user.py`**

```python
import enum
from datetime import datetime
from sqlalchemy import BigInteger, String, Enum, TIMESTAMP, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column
from app.database import Base


class OAuthProvider(str, enum.Enum):
    google = "google"
    microsoft = "microsoft"


class UserRole(str, enum.Enum):
    admin = "admin"
    analyst = "analyst"


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    name: Mapped[str | None] = mapped_column(String(255))
    avatar_url: Mapped[str | None] = mapped_column(String(512))
    oauth_provider: Mapped[OAuthProvider] = mapped_column(Enum(OAuthProvider), nullable=False)
    oauth_sub: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    role: Mapped[UserRole] = mapped_column(Enum(UserRole), default=UserRole.analyst, nullable=False)
    created_at: Mapped[datetime] = mapped_column(TIMESTAMP, default=datetime.utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(TIMESTAMP, nullable=True)


class Session(Base):
    __tablename__ = "sessions"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(TIMESTAMP, nullable=False)
    created_at: Mapped[datetime] = mapped_column(TIMESTAMP, default=datetime.utcnow)
```

- [ ] **Step 3: Create `backend/app/models/asset.py`**

```python
import enum
from datetime import datetime
from sqlalchemy import BigInteger, String, Enum, TIMESTAMP, Integer, ForeignKey, Text
from sqlalchemy.orm import Mapped, mapped_column
from app.database import Base


class AssetType(str, enum.Enum):
    domain = "domain"
    ip_range = "ip_range"
    cidr = "cidr"


class AssetStatus(str, enum.Enum):
    active = "active"
    paused = "paused"
    error = "error"


class ScanJobType(str, enum.Enum):
    vuln_scan = "vuln_scan"
    sca = "sca"
    ssl_check = "ssl_check"


class ScanJobStatus(str, enum.Enum):
    pending = "pending"
    running = "running"
    done = "done"
    failed = "failed"


class Asset(Base):
    __tablename__ = "assets"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    url: Mapped[str | None] = mapped_column(String(512))
    ip_range: Mapped[str | None] = mapped_column(String(255))
    type: Mapped[AssetType] = mapped_column(Enum(AssetType), nullable=False)
    status: Mapped[AssetStatus] = mapped_column(Enum(AssetStatus), default=AssetStatus.active, nullable=False)
    scan_interval_hours: Mapped[int] = mapped_column(Integer, default=24, nullable=False)
    last_scan_at: Mapped[datetime | None] = mapped_column(TIMESTAMP, nullable=True)
    next_scan_at: Mapped[datetime | None] = mapped_column(TIMESTAMP, nullable=True)
    created_at: Mapped[datetime] = mapped_column(TIMESTAMP, default=datetime.utcnow)
    deleted_at: Mapped[datetime | None] = mapped_column(TIMESTAMP, nullable=True)


class ScanJob(Base):
    __tablename__ = "scan_jobs"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    asset_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("assets.id", ondelete="RESTRICT"), nullable=False)
    celery_task_id: Mapped[str | None] = mapped_column(String(255))
    type: Mapped[ScanJobType] = mapped_column(Enum(ScanJobType), nullable=False)
    status: Mapped[ScanJobStatus] = mapped_column(Enum(ScanJobStatus), default=ScanJobStatus.pending, nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(TIMESTAMP, nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(TIMESTAMP, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
```

- [ ] **Step 4: Create `backend/app/models/vulnerability.py`**

```python
import enum
from datetime import datetime
from sqlalchemy import BigInteger, String, Enum, TIMESTAMP, Text, Numeric, ForeignKey, Index
from sqlalchemy.orm import Mapped, mapped_column
from app.database import Base


class VulnSeverity(str, enum.Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


class VulnStatus(str, enum.Enum):
    open = "open"
    fixed = "fixed"
    accepted = "accepted"


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    __table_args__ = (
        Index("ix_vuln_severity", "severity"),
        Index("ix_vuln_status", "status"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    asset_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("assets.id", ondelete="RESTRICT"), nullable=False)
    cve_id: Mapped[str | None] = mapped_column(String(20))
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[VulnSeverity] = mapped_column(Enum(VulnSeverity), nullable=False)
    cvss_score: Mapped[float | None] = mapped_column(Numeric(3, 1))
    status: Mapped[VulnStatus] = mapped_column(Enum(VulnStatus), default=VulnStatus.open, nullable=False)
    remediation: Mapped[str | None] = mapped_column(Text)
    discovered_at: Mapped[datetime] = mapped_column(TIMESTAMP, default=datetime.utcnow)
    resolved_at: Mapped[datetime | None] = mapped_column(TIMESTAMP, nullable=True)
```

- [ ] **Step 5: Create `backend/app/models/library.py`**

```python
import enum
from datetime import datetime
from sqlalchemy import BigInteger, String, Enum, TIMESTAMP, Boolean, ForeignKey, Index
from sqlalchemy.orm import Mapped, mapped_column
from app.database import Base


class Ecosystem(str, enum.Enum):
    npm = "npm"
    pypi = "pypi"
    maven = "maven"
    gem = "gem"


class Library(Base):
    __tablename__ = "libraries"
    __table_args__ = (
        Index("ix_lib_is_outdated", "is_outdated"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    asset_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("assets.id", ondelete="RESTRICT"), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    ecosystem: Mapped[Ecosystem] = mapped_column(Enum(Ecosystem), nullable=False)
    current_version: Mapped[str | None] = mapped_column(String(50))
    latest_version: Mapped[str | None] = mapped_column(String(50))
    license_type: Mapped[str | None] = mapped_column(String(50))
    is_outdated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    has_vulnerability: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    last_checked_at: Mapped[datetime | None] = mapped_column(TIMESTAMP, nullable=True)
```

- [ ] **Step 6: Create `backend/app/models/intel.py`**

```python
import enum
from datetime import datetime
from sqlalchemy import BigInteger, String, Enum, TIMESTAMP, Text
from sqlalchemy.orm import Mapped, mapped_column
from app.database import Base


class IntelCategory(str, enum.Enum):
    regulation = "regulation"
    zero_day = "zero-day"
    advisory = "advisory"
    news = "news"


class IntelAlert(Base):
    __tablename__ = "intel_alerts"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    source_name: Mapped[str] = mapped_column(String(100), nullable=False)
    source_url: Mapped[str | None] = mapped_column(String(512))
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    link: Mapped[str | None] = mapped_column(String(512))
    summary: Mapped[str | None] = mapped_column(Text)
    category: Mapped[IntelCategory] = mapped_column(Enum(IntelCategory), nullable=False)
    published_at: Mapped[datetime | None] = mapped_column(TIMESTAMP, nullable=True)
    ingested_at: Mapped[datetime] = mapped_column(TIMESTAMP, default=datetime.utcnow)
```

- [ ] **Step 7: Verify all models import cleanly**

```bash
cd backend
python -c "from app.models import User, UserSession, Asset, ScanJob, Vulnerability, Library, IntelAlert; print('All models OK')"
```

Expected: `All models OK`

- [ ] **Step 8: Commit**

```bash
git add backend/app/models/
git commit -m "feat: SQLAlchemy ORM models for all 7 tables"
```

---

## Task 4: Alembic Migration Setup

**Files:**
- Create: `backend/alembic.ini`
- Create: `backend/alembic/env.py`
- Create: `backend/alembic/versions/` (directory)

- [ ] **Step 1: Initialise Alembic**

```bash
cd backend
alembic init alembic
```

- [ ] **Step 2: Update `backend/alembic/env.py`** to use async engine and import all models

Replace the generated `env.py` with:

```python
import asyncio
from logging.config import fileConfig
from sqlalchemy import pool
from sqlalchemy.ext.asyncio import async_engine_from_config
from alembic import context
from app.config import get_settings
from app.database import Base
import app.models  # noqa: F401 — registers all models with Base.metadata

config = context.config
config.set_main_option("sqlalchemy.url", get_settings().database_url)

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def run_migrations_offline():
    context.configure(
        url=get_settings().database_url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection):
    context.configure(connection=connection, target_metadata=target_metadata)
    with context.begin_transaction():
        context.run_migrations()


async def run_async_migrations():
    connectable = async_engine_from_config(
        config.get_section(config.config_ini_section),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    async with connectable.connect() as connection:
        await connection.run_sync(do_run_migrations)
    await connectable.dispose()


def run_migrations_online():
    asyncio.run(run_async_migrations())


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
```

- [ ] **Step 3: Generate initial migration**

```bash
cd backend
alembic revision --autogenerate -m "initial schema"
```

Expected: Creates `alembic/versions/<hash>_initial_schema.py` with all 7 tables.

- [ ] **Step 4: Ensure MySQL is running, then apply migration**

```bash
docker compose up mysql -d
sleep 5
cd backend
alembic upgrade head
```

Expected: `Running upgrade  -> <hash>, initial schema`

- [ ] **Step 5: Verify tables exist**

```bash
docker compose exec mysql mysql -uccc -pccc ccc -e "SHOW TABLES;"
```

Expected: Lists `assets`, `intel_alerts`, `libraries`, `scan_jobs`, `sessions`, `users`, `vulnerabilities`.

- [ ] **Step 6: Commit**

```bash
git add backend/alembic/
git commit -m "feat: Alembic async migration with initial schema"
```

---

## Task 5: pytest Fixtures + Auth Session Logic

**Files:**
- Create: `backend/tests/__init__.py`
- Create: `backend/tests/conftest.py`
- Create: `backend/app/auth/__init__.py`
- Create: `backend/app/auth/session.py`
- Test: `backend/tests/test_auth_session.py`

- [ ] **Step 1: Write failing test for session token hashing**

Create `backend/tests/test_auth_session.py`:

```python
import pytest
from app.auth.session import hash_token, generate_token


def test_generate_token_is_64_chars():
    token = generate_token()
    assert len(token) == 64


def test_hash_token_is_deterministic():
    token = generate_token()
    assert hash_token(token) == hash_token(token)


def test_hash_token_differs_from_token():
    token = generate_token()
    assert hash_token(token) != token


def test_different_tokens_produce_different_hashes():
    t1, t2 = generate_token(), generate_token()
    assert hash_token(t1) != hash_token(t2)
```

- [ ] **Step 2: Run test to confirm it fails**

```bash
cd backend
pytest tests/test_auth_session.py -v
```

Expected: `ImportError` — `app.auth.session` not found.

- [ ] **Step 3: Create `backend/app/auth/__init__.py`** (empty)

```python
```

- [ ] **Step 4: Create `backend/app/auth/session.py`**

```python
import hashlib
import secrets
from datetime import datetime, timedelta
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.models.user import Session, User
from app.config import get_settings


def generate_token() -> str:
    return secrets.token_hex(32)  # 64 hex chars


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


async def create_session(db: AsyncSession, user_id: int) -> str:
    token = generate_token()
    settings = get_settings()
    expires_at = datetime.utcnow() + timedelta(hours=settings.session_ttl_hours)
    session = Session(
        user_id=user_id,
        token_hash=hash_token(token),
        expires_at=expires_at,
    )
    db.add(session)
    await db.commit()
    return token


async def get_user_from_token(db: AsyncSession, token: str) -> User | None:
    token_hash = hash_token(token)
    result = await db.execute(
        select(Session).where(
            Session.token_hash == token_hash,
            Session.expires_at > datetime.utcnow(),
        )
    )
    session = result.scalar_one_or_none()
    if session is None:
        return None
    user_result = await db.execute(select(User).where(User.id == session.user_id))
    return user_result.scalar_one_or_none()


async def delete_session(db: AsyncSession, token: str) -> None:
    token_hash = hash_token(token)
    result = await db.execute(select(Session).where(Session.token_hash == token_hash))
    session = result.scalar_one_or_none()
    if session:
        await db.delete(session)
        await db.commit()
```

- [ ] **Step 5: Run tests to confirm they pass**

```bash
cd backend
pytest tests/test_auth_session.py -v
```

Expected: 4 passed.

- [ ] **Step 6: Create `backend/tests/conftest.py`**

```python
import pytest
import pytest_asyncio
from httpx import AsyncClient, ASGITransport
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker

from app.database import Base, get_db
from app.models.user import User, OAuthProvider, UserRole, Session as UserSession
from app.auth.session import hash_token
from datetime import datetime, timedelta

TEST_DB_URL = "sqlite+aiosqlite:///:memory:"


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine(TEST_DB_URL)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        yield session
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await engine.dispose()


@pytest_asyncio.fixture
async def admin_user(db):
    user = User(
        email="admin@test.com",
        name="Admin",
        oauth_provider=OAuthProvider.google,
        oauth_sub="google-sub-123",
        role=UserRole.admin,
    )
    db.add(user)
    await db.commit()
    await db.refresh(user)
    return user


@pytest_asyncio.fixture
async def admin_token(db, admin_user):
    token = "test-token-abcdef1234567890abcdef1234567890abcdef1234567890abcdef12345678"
    session = UserSession(
        user_id=admin_user.id,
        token_hash=hash_token(token),
        expires_at=datetime.utcnow() + timedelta(hours=24),
    )
    db.add(session)
    await db.commit()
    return token


@pytest_asyncio.fixture
async def client(db):
    from app.main import app
    async def override_db():
        yield db
    app.dependency_overrides[get_db] = override_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c
    app.dependency_overrides.clear()
```

- [ ] **Step 7: Create `backend/pytest.ini`**

```ini
[pytest]
asyncio_mode = auto
```

- [ ] **Step 8: Commit**

```bash
git add backend/app/auth/ backend/tests/ backend/pytest.ini
git commit -m "feat: session token hashing + pytest fixtures"
```

---

## Task 6: FastAPI App + Auth Middleware + Auth Router

**Files:**
- Create: `backend/app/schemas/__init__.py`
- Create: `backend/app/schemas/user.py`
- Create: `backend/app/auth/middleware.py`
- Create: `backend/app/auth/router.py`
- Create: `backend/app/main.py`
- Test: `backend/tests/test_auth.py`

- [ ] **Step 1: Write failing auth middleware test**

Create `backend/tests/test_auth.py`:

```python
import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_unauthenticated_request_returns_401(client: AsyncClient):
    response = await client.get("/api/v1/assets")
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_auth_me_returns_user(client: AsyncClient, admin_user, admin_token):
    response = await client.get(
        "/auth/me",
        cookies={"session": admin_token},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["email"] == "admin@test.com"
    assert data["role"] == "admin"


@pytest.mark.asyncio
async def test_auth_me_without_cookie_returns_401(client: AsyncClient):
    response = await client.get("/auth/me")
    assert response.status_code == 401
```

- [ ] **Step 2: Run to confirm failure**

```bash
cd backend
pytest tests/test_auth.py -v
```

Expected: `ImportError` or connection error — `app.main` not found.

- [ ] **Step 3: Create `backend/app/schemas/user.py`**

```python
from pydantic import BaseModel
from app.models.user import UserRole


class UserOut(BaseModel):
    id: int
    email: str
    name: str | None
    avatar_url: str | None
    role: UserRole

    model_config = {"from_attributes": True}
```

- [ ] **Step 4: Create `backend/app/schemas/__init__.py`** (empty)

```python
```

- [ ] **Step 5: Create `backend/app/auth/middleware.py`**

```python
from fastapi import Cookie, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from app.database import get_db
from app.auth.session import get_user_from_token
from app.models.user import User


async def get_current_user(
    session: str | None = Cookie(default=None),
    db: AsyncSession = Depends(get_db),
) -> User:
    if not session:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")
    user = await get_user_from_token(db, session)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired session")
    return user


async def require_admin(current_user: User = Depends(get_current_user)) -> User:
    from app.models.user import UserRole
    if current_user.role != UserRole.admin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin required")
    return current_user
```

- [ ] **Step 6: Create `backend/app/auth/router.py`**

```python
from fastapi import APIRouter, Depends, HTTPException, Response, Cookie
from sqlalchemy.ext.asyncio import AsyncSession
from app.database import get_db
from app.auth.middleware import get_current_user
from app.auth.session import delete_session
from app.schemas.user import UserOut
from app.models.user import User

router = APIRouter(prefix="/auth", tags=["auth"])


@router.get("/login")
async def login(provider: str):
    # OAuth2 redirect — implemented in Asset Scanning pillar spec
    # Stub returns provider info for now
    if provider not in ("google", "microsoft"):
        raise HTTPException(status_code=400, detail="Invalid provider")
    return {"message": f"OAuth2 flow for {provider} — configure client credentials to enable"}


@router.get("/me", response_model=UserOut)
async def me(current_user: User = Depends(get_current_user)):
    return current_user


@router.post("/logout")
async def logout(
    response: Response,
    session: str | None = Cookie(default=None),
    db: AsyncSession = Depends(get_db),
):
    if session:
        await delete_session(db, session)
    response.delete_cookie("session")
    return {"message": "Logged out"}
```

- [ ] **Step 7: Create `backend/app/main.py`**

```python
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.auth.router import router as auth_router

app = FastAPI(title="CISO Control Center API", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)

# API v1 router — routes added in Tasks 7-9
from fastapi import APIRouter
api_v1 = APIRouter(prefix="/api/v1")
app.include_router(api_v1)
```

- [ ] **Step 8: Run auth tests**

```bash
cd backend
pytest tests/test_auth.py -v
```

Expected: 3 passed.

- [ ] **Step 9: Commit**

```bash
git add backend/app/main.py backend/app/auth/middleware.py backend/app/auth/router.py backend/app/schemas/
git commit -m "feat: FastAPI app, auth middleware, /auth router"
```

---

## Task 7: Assets API

**Files:**
- Create: `backend/app/schemas/asset.py`
- Create: `backend/app/api/__init__.py`
- Create: `backend/app/api/v1/__init__.py`
- Create: `backend/app/api/v1/assets.py`
- Modify: `backend/app/main.py`
- Test: `backend/tests/test_assets.py`

- [ ] **Step 1: Write failing asset API tests**

Create `backend/tests/test_assets.py`:

```python
import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_list_assets_empty(client: AsyncClient, admin_token):
    r = await client.get("/api/v1/assets", cookies={"session": admin_token})
    assert r.status_code == 200
    body = r.json()
    assert body["data"] == []
    assert body["total"] == 0


@pytest.mark.asyncio
async def test_create_asset(client: AsyncClient, admin_token):
    r = await client.post(
        "/api/v1/assets",
        json={"name": "Main Site", "url": "https://example.com", "type": "domain"},
        cookies={"session": admin_token},
    )
    assert r.status_code == 201
    body = r.json()
    assert body["name"] == "Main Site"
    assert body["status"] == "active"
    assert body["id"] is not None


@pytest.mark.asyncio
async def test_get_asset(client: AsyncClient, admin_token):
    create = await client.post(
        "/api/v1/assets",
        json={"name": "API Asset", "url": "https://api.example.com", "type": "domain"},
        cookies={"session": admin_token},
    )
    asset_id = create.json()["id"]
    r = await client.get(f"/api/v1/assets/{asset_id}", cookies={"session": admin_token})
    assert r.status_code == 200
    assert r.json()["id"] == asset_id


@pytest.mark.asyncio
async def test_soft_delete_asset(client: AsyncClient, admin_token):
    create = await client.post(
        "/api/v1/assets",
        json={"name": "To Delete", "url": "https://delete.example.com", "type": "domain"},
        cookies={"session": admin_token},
    )
    asset_id = create.json()["id"]
    r = await client.delete(f"/api/v1/assets/{asset_id}", cookies={"session": admin_token})
    assert r.status_code == 204
    # Soft deleted — should not appear in list
    list_r = await client.get("/api/v1/assets", cookies={"session": admin_token})
    ids = [a["id"] for a in list_r.json()["data"]]
    assert asset_id not in ids
```

- [ ] **Step 2: Run to confirm failure**

```bash
cd backend
pytest tests/test_assets.py -v
```

Expected: `404` or routing errors — routes not yet registered.

- [ ] **Step 3: Create `backend/app/schemas/asset.py`**

```python
from pydantic import BaseModel
from datetime import datetime
from app.models.asset import AssetType, AssetStatus


class AssetCreate(BaseModel):
    name: str
    url: str | None = None
    ip_range: str | None = None
    type: AssetType
    scan_interval_hours: int = 24


class AssetUpdate(BaseModel):
    name: str | None = None
    status: AssetStatus | None = None
    scan_interval_hours: int | None = None


class AssetOut(BaseModel):
    id: int
    name: str
    url: str | None
    ip_range: str | None
    type: AssetType
    status: AssetStatus
    scan_interval_hours: int
    last_scan_at: datetime | None
    next_scan_at: datetime | None
    created_at: datetime

    model_config = {"from_attributes": True}


class PaginatedAssets(BaseModel):
    data: list[AssetOut]
    total: int
    page: int
    per_page: int
```

- [ ] **Step 4: Create `backend/app/api/__init__.py`** and `backend/app/api/v1/__init__.py`** (both empty)**

```python
```

- [ ] **Step 5: Create `backend/app/api/v1/assets.py`**

```python
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, status, Response
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from app.database import get_db
from app.auth.middleware import get_current_user
from app.models.asset import Asset, AssetStatus, ScanJob, ScanJobType
from app.models.user import User
from app.schemas.asset import AssetCreate, AssetUpdate, AssetOut, PaginatedAssets

router = APIRouter(prefix="/assets", tags=["assets"])


@router.get("", response_model=PaginatedAssets)
async def list_assets(
    page: int = 1,
    per_page: int = 25,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    q = select(Asset).where(Asset.deleted_at.is_(None))
    total_result = await db.execute(select(func.count()).select_from(q.subquery()))
    total = total_result.scalar_one()
    result = await db.execute(q.offset((page - 1) * per_page).limit(per_page))
    assets = result.scalars().all()
    return PaginatedAssets(data=list(assets), total=total, page=page, per_page=per_page)


@router.post("", response_model=AssetOut, status_code=status.HTTP_201_CREATED)
async def create_asset(
    body: AssetCreate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    asset = Asset(**body.model_dump())
    db.add(asset)
    await db.commit()
    await db.refresh(asset)
    return asset


@router.get("/{asset_id}", response_model=AssetOut)
async def get_asset(
    asset_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    result = await db.execute(select(Asset).where(Asset.id == asset_id, Asset.deleted_at.is_(None)))
    asset = result.scalar_one_or_none()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    return asset


@router.patch("/{asset_id}", response_model=AssetOut)
async def update_asset(
    asset_id: int,
    body: AssetUpdate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    result = await db.execute(select(Asset).where(Asset.id == asset_id, Asset.deleted_at.is_(None)))
    asset = result.scalar_one_or_none()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    for field, value in body.model_dump(exclude_none=True).items():
        setattr(asset, field, value)
    await db.commit()
    await db.refresh(asset)
    return asset


@router.delete("/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_asset(
    asset_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    result = await db.execute(select(Asset).where(Asset.id == asset_id, Asset.deleted_at.is_(None)))
    asset = result.scalar_one_or_none()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    asset.deleted_at = datetime.utcnow()
    await db.commit()


@router.post("/{asset_id}/scan", status_code=status.HTTP_202_ACCEPTED)
async def trigger_scan(
    asset_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    result = await db.execute(select(Asset).where(Asset.id == asset_id, Asset.deleted_at.is_(None)))
    asset = result.scalar_one_or_none()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    job = ScanJob(asset_id=asset_id, type=ScanJobType.vuln_scan)
    db.add(job)
    await db.commit()
    await db.refresh(job)
    # Celery task enqueue — implemented in Task 11
    return {"scan_job_id": job.id, "status": "pending"}


@router.get("/{asset_id}/scan-jobs")
async def list_scan_jobs(
    asset_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    result = await db.execute(select(Asset).where(Asset.id == asset_id, Asset.deleted_at.is_(None)))
    if not result.scalar_one_or_none():
        raise HTTPException(status_code=404, detail="Asset not found")
    jobs_result = await db.execute(
        select(ScanJob).where(ScanJob.asset_id == asset_id).order_by(ScanJob.id.desc())
    )
    jobs = jobs_result.scalars().all()
    return {"data": [{"id": j.id, "type": j.type, "status": j.status, "started_at": j.started_at, "completed_at": j.completed_at} for j in jobs]}
```

- [ ] **Step 6: Register router in `backend/app/main.py`**

Replace the `api_v1` block:

```python
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi import APIRouter
from app.auth.router import router as auth_router
from app.api.v1.assets import router as assets_router

app = FastAPI(title="CISO Control Center API", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)

api_v1 = APIRouter(prefix="/api/v1")
api_v1.include_router(assets_router)
app.include_router(api_v1)
```

- [ ] **Step 7: Run asset tests**

```bash
cd backend
pytest tests/test_assets.py tests/test_auth.py -v
```

Expected: All 7 tests pass.

- [ ] **Step 8: Commit**

```bash
git add backend/app/api/ backend/app/schemas/asset.py backend/app/main.py
git commit -m "feat: assets CRUD API with soft delete"
```

---

## Task 8: Vulnerabilities + Libraries API

**Files:**
- Create: `backend/app/schemas/vulnerability.py`
- Create: `backend/app/schemas/library.py`
- Create: `backend/app/api/v1/vulnerabilities.py`
- Create: `backend/app/api/v1/libraries.py`
- Modify: `backend/app/main.py`
- Test: `backend/tests/test_vulnerabilities.py`
- Test: `backend/tests/test_libraries.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_vulnerabilities.py`:

```python
import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_list_vulnerabilities_empty(client: AsyncClient, admin_token):
    r = await client.get("/api/v1/vulnerabilities", cookies={"session": admin_token})
    assert r.status_code == 200
    assert r.json()["data"] == []


@pytest.mark.asyncio
async def test_patch_vulnerability_status(client: AsyncClient, admin_token, db):
    from app.models.asset import Asset, AssetType
    from app.models.vulnerability import Vulnerability, VulnSeverity, VulnStatus
    asset = Asset(name="Test", type=AssetType.domain)
    db.add(asset)
    await db.commit()
    await db.refresh(asset)
    vuln = Vulnerability(asset_id=asset.id, title="Test Vuln", severity=VulnSeverity.high)
    db.add(vuln)
    await db.commit()
    await db.refresh(vuln)
    r = await client.patch(
        f"/api/v1/vulnerabilities/{vuln.id}",
        json={"status": "fixed"},
        cookies={"session": admin_token},
    )
    assert r.status_code == 200
    assert r.json()["status"] == "fixed"
```

Create `backend/tests/test_libraries.py`:

```python
import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_list_libraries_empty(client: AsyncClient, admin_token):
    r = await client.get("/api/v1/libraries", cookies={"session": admin_token})
    assert r.status_code == 200
    assert r.json()["data"] == []
```

- [ ] **Step 2: Run to confirm failure**

```bash
cd backend
pytest tests/test_vulnerabilities.py tests/test_libraries.py -v
```

Expected: 404 errors.

- [ ] **Step 3: Create `backend/app/schemas/vulnerability.py`**

```python
from pydantic import BaseModel
from datetime import datetime
from app.models.vulnerability import VulnSeverity, VulnStatus


class VulnerabilityOut(BaseModel):
    id: int
    asset_id: int
    cve_id: str | None
    title: str
    description: str | None
    severity: VulnSeverity
    cvss_score: float | None
    status: VulnStatus
    remediation: str | None
    discovered_at: datetime
    resolved_at: datetime | None

    model_config = {"from_attributes": True}


class VulnerabilityStatusUpdate(BaseModel):
    status: VulnStatus


class PaginatedVulnerabilities(BaseModel):
    data: list[VulnerabilityOut]
    total: int
    page: int
    per_page: int
```

- [ ] **Step 4: Create `backend/app/schemas/library.py`**

```python
from pydantic import BaseModel
from datetime import datetime
from app.models.library import Ecosystem


class LibraryOut(BaseModel):
    id: int
    asset_id: int
    name: str
    ecosystem: Ecosystem
    current_version: str | None
    latest_version: str | None
    license_type: str | None
    is_outdated: bool
    has_vulnerability: bool
    last_checked_at: datetime | None

    model_config = {"from_attributes": True}


class PaginatedLibraries(BaseModel):
    data: list[LibraryOut]
    total: int
    page: int
    per_page: int
```

- [ ] **Step 5: Create `backend/app/api/v1/vulnerabilities.py`**

```python
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from app.database import get_db
from app.auth.middleware import get_current_user
from app.models.vulnerability import Vulnerability, VulnSeverity, VulnStatus
from app.models.user import User
from app.schemas.vulnerability import VulnerabilityOut, VulnerabilityStatusUpdate, PaginatedVulnerabilities

router = APIRouter(prefix="/vulnerabilities", tags=["vulnerabilities"])


@router.get("", response_model=PaginatedVulnerabilities)
async def list_vulnerabilities(
    page: int = 1,
    per_page: int = 25,
    severity: VulnSeverity | None = None,
    status: VulnStatus | None = None,
    asset_id: int | None = None,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    q = select(Vulnerability)
    if severity:
        q = q.where(Vulnerability.severity == severity)
    if status:
        q = q.where(Vulnerability.status == status)
    if asset_id:
        q = q.where(Vulnerability.asset_id == asset_id)
    total = (await db.execute(select(func.count()).select_from(q.subquery()))).scalar_one()
    result = await db.execute(q.offset((page - 1) * per_page).limit(per_page))
    return PaginatedVulnerabilities(data=list(result.scalars().all()), total=total, page=page, per_page=per_page)


@router.get("/{vuln_id}", response_model=VulnerabilityOut)
async def get_vulnerability(
    vuln_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    result = await db.execute(select(Vulnerability).where(Vulnerability.id == vuln_id))
    vuln = result.scalar_one_or_none()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    return vuln


@router.patch("/{vuln_id}", response_model=VulnerabilityOut)
async def update_vulnerability_status(
    vuln_id: int,
    body: VulnerabilityStatusUpdate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    result = await db.execute(select(Vulnerability).where(Vulnerability.id == vuln_id))
    vuln = result.scalar_one_or_none()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    vuln.status = body.status
    if body.status == VulnStatus.fixed:
        vuln.resolved_at = datetime.utcnow()
    await db.commit()
    await db.refresh(vuln)
    return vuln
```

- [ ] **Step 6: Create `backend/app/api/v1/libraries.py`**

```python
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from app.database import get_db
from app.auth.middleware import get_current_user
from app.models.library import Library
from app.models.user import User
from app.schemas.library import LibraryOut, PaginatedLibraries

router = APIRouter(prefix="/libraries", tags=["libraries"])


@router.get("", response_model=PaginatedLibraries)
async def list_libraries(
    page: int = 1,
    per_page: int = 25,
    asset_id: int | None = None,
    is_outdated: bool | None = None,
    has_vulnerability: bool | None = None,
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
    total = (await db.execute(select(func.count()).select_from(q.subquery()))).scalar_one()
    result = await db.execute(q.offset((page - 1) * per_page).limit(per_page))
    return PaginatedLibraries(data=list(result.scalars().all()), total=total, page=page, per_page=per_page)


@router.get("/{library_id}", response_model=LibraryOut)
async def get_library(
    library_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    result = await db.execute(select(Library).where(Library.id == library_id))
    lib = result.scalar_one_or_none()
    if not lib:
        raise HTTPException(status_code=404, detail="Library not found")
    return lib
```

- [ ] **Step 7: Register routers in `backend/app/main.py`**

```python
from fastapi import FastAPI
from fastapi import APIRouter
from fastapi.middleware.cors import CORSMiddleware
from app.auth.router import router as auth_router
from app.api.v1.assets import router as assets_router
from app.api.v1.vulnerabilities import router as vulns_router
from app.api.v1.libraries import router as libraries_router

app = FastAPI(title="CISO Control Center API", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)

api_v1 = APIRouter(prefix="/api/v1")
api_v1.include_router(assets_router)
api_v1.include_router(vulns_router)
api_v1.include_router(libraries_router)
app.include_router(api_v1)
```

- [ ] **Step 8: Run all backend tests**

```bash
cd backend
pytest tests/ -v
```

Expected: All tests pass.

- [ ] **Step 9: Commit**

```bash
git add backend/app/api/v1/vulnerabilities.py backend/app/api/v1/libraries.py backend/app/schemas/vulnerability.py backend/app/schemas/library.py backend/app/main.py backend/tests/
git commit -m "feat: vulnerabilities and libraries API"
```

---

## Task 9: Intel + Dashboard + Settings API

**Files:**
- Create: `backend/app/schemas/intel.py`
- Create: `backend/app/api/v1/intel.py`
- Create: `backend/app/api/v1/dashboard.py`
- Create: `backend/app/api/v1/settings.py`
- Modify: `backend/app/main.py`
- Test: `backend/tests/test_dashboard.py`

- [ ] **Step 1: Write failing dashboard test**

Create `backend/tests/test_dashboard.py`:

```python
import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_dashboard_summary(client: AsyncClient, admin_token):
    r = await client.get("/api/v1/dashboard/summary", cookies={"session": admin_token})
    assert r.status_code == 200
    body = r.json()
    assert "total_assets" in body
    assert "open_critical" in body
    assert "open_high" in body
    assert "open_medium" in body
    assert "open_low" in body


@pytest.mark.asyncio
async def test_recent_activity(client: AsyncClient, admin_token):
    r = await client.get("/api/v1/dashboard/recent-activity", cookies={"session": admin_token})
    assert r.status_code == 200
    assert "data" in r.json()
```

- [ ] **Step 2: Run to confirm failure**

```bash
cd backend
pytest tests/test_dashboard.py -v
```

Expected: 404 errors.

- [ ] **Step 3: Create `backend/app/schemas/intel.py`**

```python
from pydantic import BaseModel
from datetime import datetime
from app.models.intel import IntelCategory


class IntelAlertOut(BaseModel):
    id: int
    source_name: str
    source_url: str | None
    title: str
    link: str | None
    summary: str | None
    category: IntelCategory
    published_at: datetime | None
    ingested_at: datetime

    model_config = {"from_attributes": True}


class PaginatedIntelAlerts(BaseModel):
    data: list[IntelAlertOut]
    total: int
    page: int
    per_page: int
```

- [ ] **Step 4: Create `backend/app/api/v1/intel.py`**

```python
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from app.database import get_db
from app.auth.middleware import get_current_user
from app.models.intel import IntelAlert, IntelCategory
from app.models.user import User
from app.schemas.intel import IntelAlertOut, PaginatedIntelAlerts

router = APIRouter(prefix="/intel", tags=["intel"])

# Source adapters registry — expanded in Intel Hub pillar spec
REGISTERED_SOURCES = [
    {"name": "INCD", "url": "https://www.gov.il/en/departments/incd", "category": "advisory"},
    {"name": "CISA KEV", "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "category": "advisory"},
]


@router.get("/alerts", response_model=PaginatedIntelAlerts)
async def list_alerts(
    page: int = 1,
    per_page: int = 25,
    category: IntelCategory | None = None,
    source: str | None = None,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    q = select(IntelAlert)
    if category:
        q = q.where(IntelAlert.category == category)
    if source:
        q = q.where(IntelAlert.source_name == source)
    total = (await db.execute(select(func.count()).select_from(q.subquery()))).scalar_one()
    result = await db.execute(q.order_by(IntelAlert.ingested_at.desc()).offset((page - 1) * per_page).limit(per_page))
    return PaginatedIntelAlerts(data=list(result.scalars().all()), total=total, page=page, per_page=per_page)


@router.get("/alerts/{alert_id}", response_model=IntelAlertOut)
async def get_alert(
    alert_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    result = await db.execute(select(IntelAlert).where(IntelAlert.id == alert_id))
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


@router.get("/sources")
async def list_sources(_: User = Depends(get_current_user)):
    return {"data": REGISTERED_SOURCES}
```

- [ ] **Step 5: Create `backend/app/api/v1/dashboard.py`**

```python
from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from app.database import get_db
from app.auth.middleware import get_current_user
from app.models.asset import Asset
from app.models.vulnerability import Vulnerability, VulnSeverity, VulnStatus
from app.models.scan_job import ScanJob  # noqa — imported for activity
from app.models.user import User

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/summary")
async def summary(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    total_assets = (await db.execute(
        select(func.count(Asset.id)).where(Asset.deleted_at.is_(None))
    )).scalar_one()

    async def count_open(severity: VulnSeverity) -> int:
        return (await db.execute(
            select(func.count(Vulnerability.id)).where(
                Vulnerability.severity == severity,
                Vulnerability.status == VulnStatus.open,
            )
        )).scalar_one()

    return {
        "total_assets": total_assets,
        "open_critical": await count_open(VulnSeverity.critical),
        "open_high": await count_open(VulnSeverity.high),
        "open_medium": await count_open(VulnSeverity.medium),
        "open_low": await count_open(VulnSeverity.low),
    }


@router.get("/recent-activity")
async def recent_activity(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    from app.models.asset import ScanJob
    jobs_result = await db.execute(
        select(ScanJob).order_by(ScanJob.id.desc()).limit(20)
    )
    jobs = jobs_result.scalars().all()
    return {
        "data": [
            {
                "type": "scan_job",
                "asset_id": j.asset_id,
                "scan_type": j.type,
                "status": j.status,
                "completed_at": j.completed_at,
            }
            for j in jobs
        ]
    }
```

- [ ] **Step 6: Create `backend/app/api/v1/settings.py`**

```python
from fastapi import APIRouter, Depends
from pydantic import BaseModel
from app.auth.middleware import require_admin
from app.models.user import User

router = APIRouter(prefix="/settings", tags=["settings"])

# In-memory settings store — replace with DB table in a future iteration
_settings: dict = {
    "default_scan_interval_hours": 24,
    "webhook_slack_url": "",
    "webhook_teams_url": "",
    "notifications_enabled": False,
}


class SettingsUpdate(BaseModel):
    default_scan_interval_hours: int | None = None
    webhook_slack_url: str | None = None
    webhook_teams_url: str | None = None
    notifications_enabled: bool | None = None


@router.get("")
async def get_settings(_: User = Depends(require_admin)):
    return _settings


@router.patch("")
async def update_settings(body: SettingsUpdate, _: User = Depends(require_admin)):
    for field, value in body.model_dump(exclude_none=True).items():
        _settings[field] = value
    return _settings
```

- [ ] **Step 7: Register all remaining routers in `backend/app/main.py`**

```python
from fastapi import FastAPI, APIRouter
from fastapi.middleware.cors import CORSMiddleware
from app.auth.router import router as auth_router
from app.api.v1.assets import router as assets_router
from app.api.v1.vulnerabilities import router as vulns_router
from app.api.v1.libraries import router as libraries_router
from app.api.v1.intel import router as intel_router
from app.api.v1.dashboard import router as dashboard_router
from app.api.v1.settings import router as settings_router

app = FastAPI(title="CISO Control Center API", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)

api_v1 = APIRouter(prefix="/api/v1")
api_v1.include_router(assets_router)
api_v1.include_router(vulns_router)
api_v1.include_router(libraries_router)
api_v1.include_router(intel_router)
api_v1.include_router(dashboard_router)
api_v1.include_router(settings_router)
app.include_router(api_v1)
```

- [ ] **Step 8: Run full test suite**

```bash
cd backend
pytest tests/ -v
```

Expected: All tests pass.

- [ ] **Step 9: Commit**

```bash
git add backend/app/api/v1/intel.py backend/app/api/v1/dashboard.py backend/app/api/v1/settings.py backend/app/schemas/intel.py backend/app/main.py backend/tests/test_dashboard.py
git commit -m "feat: intel, dashboard, and settings API endpoints"
```

---

## Task 10: Celery Worker Setup

**Files:**
- Create: `backend/workers/__init__.py`
- Create: `backend/workers/celery_app.py`
- Create: `backend/workers/scans.py`
- Create: `backend/workers/intel_tasks.py`

- [ ] **Step 1: Create `backend/workers/__init__.py`** (empty)

```python
```

- [ ] **Step 2: Create `backend/workers/celery_app.py`**

```python
from celery import Celery
from celery.schedules import crontab
import os

REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")

celery_app = Celery(
    "ccc",
    broker=REDIS_URL,
    backend=REDIS_URL,
    include=["workers.scans", "workers.intel_tasks"],
)

celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    task_routes={
        "workers.scans.*": {"queue": "scans"},
        "workers.intel_tasks.*": {"queue": "intel"},
    },
    beat_schedule={
        "check-scan-schedule": {
            "task": "workers.scans.check_scan_schedule",
            "schedule": 300,  # every 5 minutes
        },
        "fetch-intel-feeds": {
            "task": "workers.intel_tasks.fetch_intel_feeds",
            "schedule": crontab(minute=0, hour="*/6"),
        },
        "run-daily-sca": {
            "task": "workers.scans.run_daily_sca",
            "schedule": crontab(minute=0, hour=2),
        },
        "purge-expired-sessions": {
            "task": "workers.intel_tasks.purge_expired_sessions",
            "schedule": crontab(minute=0),  # hourly
        },
    },
)
```

- [ ] **Step 3: Create `backend/workers/scans.py`**

```python
from workers.celery_app import celery_app
import logging

logger = logging.getLogger(__name__)


@celery_app.task(bind=True, name="workers.scans.run_vuln_scan")
def run_vuln_scan(self, asset_id: int):
    """Stub: run OWASP/port/SSL vulnerability scan for an asset."""
    logger.info("run_vuln_scan called for asset_id=%s", asset_id)
    # Implementation added in Asset Scanning pillar spec


@celery_app.task(bind=True, name="workers.scans.run_sca_scan")
def run_sca_scan(self, asset_id: int):
    """Stub: run SCA library scan for an asset."""
    logger.info("run_sca_scan called for asset_id=%s", asset_id)
    # Implementation added in SCA pillar spec


@celery_app.task(bind=True, name="workers.scans.run_ssl_check")
def run_ssl_check(self, asset_id: int):
    """Stub: check SSL certificate validity for an asset."""
    logger.info("run_ssl_check called for asset_id=%s", asset_id)
    # Implementation added in Asset Scanning pillar spec


@celery_app.task(name="workers.scans.check_scan_schedule")
def check_scan_schedule():
    """Query assets where next_scan_at <= NOW() and enqueue run_vuln_scan."""
    logger.info("check_scan_schedule: checking for due assets")
    # Implementation added in Asset Scanning pillar spec


@celery_app.task(name="workers.scans.run_daily_sca")
def run_daily_sca():
    """Enqueue run_sca_scan for all active assets."""
    logger.info("run_daily_sca: enqueueing SCA for all active assets")
    # Implementation added in SCA pillar spec
```

- [ ] **Step 4: Create `backend/workers/intel_tasks.py`**

```python
from workers.celery_app import celery_app
import logging

logger = logging.getLogger(__name__)


@celery_app.task(name="workers.intel_tasks.fetch_intel_feeds")
def fetch_intel_feeds():
    """Stub: iterate registered source adapters and ingest new alerts."""
    logger.info("fetch_intel_feeds: polling all source adapters")
    # Implementation added in Intel Hub pillar spec


@celery_app.task(name="workers.intel_tasks.send_notifications")
def send_notifications(vuln_id: int):
    """Stub: send webhook notification for a critical vulnerability."""
    logger.info("send_notifications called for vuln_id=%s", vuln_id)
    # Implementation added in Notifications pillar spec


@celery_app.task(name="workers.intel_tasks.purge_expired_sessions")
def purge_expired_sessions():
    """Delete sessions where expires_at < NOW()."""
    logger.info("purge_expired_sessions: cleaning up expired sessions")
    # Implementation added here — straightforward DB delete
```

- [ ] **Step 5: Verify Celery can load tasks**

```bash
cd backend
docker compose up redis -d
celery -A workers.celery_app inspect registered 2>/dev/null || \
python -c "from workers.celery_app import celery_app; from workers import scans, intel_tasks; print('Tasks:', list(celery_app.tasks.keys()))"
```

Expected: Lists all 7 registered task names.

- [ ] **Step 6: Commit**

```bash
git add backend/workers/
git commit -m "feat: Celery app with beat schedule and stub scan/intel tasks"
```

---

## Task 11: Frontend Scaffold + Vite + Tailwind

**Files:**
- Create: `frontend/vite.config.ts`
- Create: `frontend/tsconfig.json`
- Create: `frontend/tailwind.config.js`
- Create: `frontend/postcss.config.js`
- Create: `frontend/src/index.css`
- Create: `frontend/index.html`
- Create: `frontend/src/main.tsx`
- Test: `frontend/src/components/StatusBadge.test.tsx`
- Create: `frontend/src/components/StatusBadge.tsx`
- Create: `frontend/vitest.config.ts`

- [ ] **Step 1: Install frontend dependencies**

```bash
cd frontend
npm install
```

- [ ] **Step 2: Create `frontend/vite.config.ts`**

```typescript
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      '/api': 'http://localhost:8000',
      '/auth': 'http://localhost:8000',
    },
  },
})
```

- [ ] **Step 3: Create `frontend/tsconfig.json`**

```json
{
  "compilerOptions": {
    "target": "ES2020",
    "lib": ["ES2020", "DOM", "DOM.Iterable"],
    "module": "ESNext",
    "moduleResolution": "bundler",
    "jsx": "react-jsx",
    "strict": true,
    "noUnusedLocals": true,
    "noUnusedParameters": true,
    "noFallthroughCasesInSwitch": true
  },
  "include": ["src"]
}
```

- [ ] **Step 4: Create `frontend/tailwind.config.js`**

```javascript
/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        surface: '#0f172a',
        'surface-2': '#1e293b',
        'surface-3': '#334155',
        accent: '#6366f1',
      },
    },
  },
}
```

- [ ] **Step 5: Create `frontend/postcss.config.js`**

```javascript
export default {
  plugins: {
    tailwindcss: {},
    autoprefixer: {},
  },
}
```

- [ ] **Step 6: Create `frontend/index.html`**

```html
<!DOCTYPE html>
<html lang="en" class="dark">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>CISO Control Center</title>
  </head>
  <body class="bg-surface text-slate-200">
    <div id="root"></div>
    <script type="module" src="/src/main.tsx"></script>
  </body>
</html>
```

- [ ] **Step 7: Create `frontend/src/index.css`**

```css
@tailwind base;
@tailwind components;
@tailwind utilities;
```

- [ ] **Step 8: Create `frontend/vitest.config.ts`**

```typescript
import { defineConfig } from 'vitest/config'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['./src/test-setup.ts'],
  },
})
```

- [ ] **Step 9: Create `frontend/src/test-setup.ts`**

```typescript
import '@testing-library/jest-dom'
```

- [ ] **Step 10: Write failing StatusBadge test**

Create `frontend/src/components/StatusBadge.test.tsx`:

```typescript
import { render, screen } from '@testing-library/react'
import { StatusBadge } from './StatusBadge'

test('renders critical badge with red styling', () => {
  render(<StatusBadge severity="critical" />)
  const badge = screen.getByText('CRITICAL')
  expect(badge).toBeInTheDocument()
  expect(badge).toHaveClass('bg-red-900')
})

test('renders high badge with amber styling', () => {
  render(<StatusBadge severity="high" />)
  expect(screen.getByText('HIGH')).toHaveClass('bg-amber-900')
})

test('renders clean badge with green styling', () => {
  render(<StatusBadge severity="clean" />)
  expect(screen.getByText('CLEAN')).toHaveClass('bg-green-900')
})
```

- [ ] **Step 11: Run test to confirm failure**

```bash
cd frontend
npm test
```

Expected: Cannot find module `./StatusBadge`.

- [ ] **Step 12: Create `frontend/src/components/StatusBadge.tsx`**

```typescript
type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'clean' | 'scanning'

interface Props {
  severity: Severity
}

const config: Record<Severity, { label: string; classes: string }> = {
  critical: { label: 'CRITICAL', classes: 'bg-red-900 text-red-300' },
  high:     { label: 'HIGH',     classes: 'bg-amber-900 text-amber-300' },
  medium:   { label: 'MEDIUM',   classes: 'bg-yellow-900 text-yellow-300' },
  low:      { label: 'LOW',      classes: 'bg-blue-900 text-blue-300' },
  info:     { label: 'INFO',     classes: 'bg-slate-700 text-slate-300' },
  clean:    { label: 'CLEAN',    classes: 'bg-green-900 text-green-300' },
  scanning: { label: 'SCANNING', classes: 'bg-indigo-900 text-indigo-300' },
}

export function StatusBadge({ severity }: Props) {
  const { label, classes } = config[severity]
  return (
    <span className={`text-xs font-semibold px-2 py-0.5 rounded ${classes}`}>
      {label}
    </span>
  )
}
```

- [ ] **Step 13: Run tests to confirm they pass**

```bash
cd frontend
npm test
```

Expected: 3 passed.

- [ ] **Step 14: Commit**

```bash
git add frontend/
git commit -m "feat: frontend scaffold with Vite, Tailwind, StatusBadge component"
```

---

## Task 12: Frontend Auth Context + Login Page

**Files:**
- Create: `frontend/src/api/client.ts`
- Create: `frontend/src/api/auth.ts`
- Create: `frontend/src/context/AuthContext.tsx`
- Create: `frontend/src/pages/Login.tsx`
- Test: `frontend/src/context/AuthContext.test.tsx`

- [ ] **Step 1: Write failing AuthContext test**

Create `frontend/src/context/AuthContext.test.tsx`:

```typescript
import { render, screen, waitFor } from '@testing-library/react'
import { AuthProvider, useAuth } from './AuthContext'
import { vi } from 'vitest'
import * as authApi from '../api/auth'

function TestChild() {
  const { user, loading } = useAuth()
  if (loading) return <div>Loading...</div>
  return <div>{user ? user.email : 'Not logged in'}</div>
}

test('shows loading then user email when authenticated', async () => {
  vi.spyOn(authApi, 'getMe').mockResolvedValue({
    id: 1, email: 'admin@test.com', name: 'Admin', avatar_url: null, role: 'admin',
  })
  render(<AuthProvider><TestChild /></AuthProvider>)
  expect(screen.getByText('Loading...')).toBeInTheDocument()
  await waitFor(() => expect(screen.getByText('admin@test.com')).toBeInTheDocument())
})

test('shows not logged in when unauthenticated', async () => {
  vi.spyOn(authApi, 'getMe').mockRejectedValue(new Error('401'))
  render(<AuthProvider><TestChild /></AuthProvider>)
  await waitFor(() => expect(screen.getByText('Not logged in')).toBeInTheDocument())
})
```

- [ ] **Step 2: Run to confirm failure**

```bash
cd frontend
npm test
```

Expected: Module not found errors.

- [ ] **Step 3: Create `frontend/src/api/client.ts`**

```typescript
import axios from 'axios'

export const apiClient = axios.create({
  baseURL: '/api/v1',
  withCredentials: true,
  headers: { 'Content-Type': 'application/json' },
})
```

- [ ] **Step 4: Create `frontend/src/api/auth.ts`**

```typescript
import axios from 'axios'

export interface User {
  id: number
  email: string
  name: string | null
  avatar_url: string | null
  role: 'admin' | 'analyst'
}

export async function getMe(): Promise<User> {
  const { data } = await axios.get<User>('/auth/me', { withCredentials: true })
  return data
}

export async function logout(): Promise<void> {
  await axios.post('/auth/logout', {}, { withCredentials: true })
}
```

- [ ] **Step 5: Create `frontend/src/context/AuthContext.tsx`**

```typescript
import { createContext, useContext, useEffect, useState, ReactNode } from 'react'
import { getMe, User } from '../api/auth'

interface AuthContextValue {
  user: User | null
  loading: boolean
  setUser: (user: User | null) => void
}

const AuthContext = createContext<AuthContextValue>({
  user: null,
  loading: true,
  setUser: () => {},
})

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    getMe()
      .then(setUser)
      .catch(() => setUser(null))
      .finally(() => setLoading(false))
  }, [])

  return (
    <AuthContext.Provider value={{ user, loading, setUser }}>
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth() {
  return useContext(AuthContext)
}
```

- [ ] **Step 6: Run auth context tests**

```bash
cd frontend
npm test
```

Expected: All tests pass.

- [ ] **Step 7: Create `frontend/src/pages/Login.tsx`**

```typescript
export function Login() {
  return (
    <div className="min-h-screen bg-surface flex items-center justify-center">
      <div className="bg-surface-2 border border-surface-3 rounded-xl p-10 w-full max-w-sm text-center">
        <div className="mb-6">
          <div className="w-12 h-12 bg-gradient-to-br from-indigo-500 to-purple-600 rounded-xl mx-auto mb-3 flex items-center justify-center text-white font-black text-lg">
            C³
          </div>
          <h1 className="text-xl font-bold text-slate-100">CISO Control Center</h1>
          <p className="text-slate-400 text-sm mt-1">Sign in to your workspace</p>
        </div>
        <div className="flex flex-col gap-3">
          <a
            href="/auth/login?provider=google"
            className="flex items-center justify-center gap-3 bg-surface border border-surface-3 hover:border-accent text-slate-200 rounded-lg px-4 py-3 text-sm font-medium transition-colors"
          >
            <svg viewBox="0 0 24 24" className="w-5 h-5" aria-hidden="true">
              <path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z"/>
              <path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z"/>
              <path fill="#FBBC05" d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.07H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.93l3.66-2.84z"/>
              <path fill="#EA4335" d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.6 3.3-4.53 6.16-4.53z"/>
            </svg>
            Continue with Google
          </a>
          <a
            href="/auth/login?provider=microsoft"
            className="flex items-center justify-center gap-3 bg-surface border border-surface-3 hover:border-accent text-slate-200 rounded-lg px-4 py-3 text-sm font-medium transition-colors"
          >
            <svg viewBox="0 0 24 24" className="w-5 h-5" aria-hidden="true">
              <path fill="#F25022" d="M1 1h10v10H1z"/>
              <path fill="#7FBA00" d="M13 1h10v10H13z"/>
              <path fill="#00A4EF" d="M1 13h10v10H1z"/>
              <path fill="#FFB900" d="M13 13h10v10H13z"/>
            </svg>
            Continue with Microsoft
          </a>
        </div>
      </div>
    </div>
  )
}
```

- [ ] **Step 8: Commit**

```bash
git add frontend/src/api/ frontend/src/context/ frontend/src/pages/Login.tsx
git commit -m "feat: AuthContext, login page with Google/Microsoft OAuth2 buttons"
```

---

## Task 13: Frontend Layout Shell + Skeleton Pages

**Files:**
- Create: `frontend/src/components/Sidebar.tsx`
- Create: `frontend/src/components/Layout.tsx`
- Create: `frontend/src/pages/Dashboard.tsx`
- Create: `frontend/src/pages/Assets.tsx`
- Create: `frontend/src/pages/Dependencies.tsx`
- Create: `frontend/src/pages/Intel.tsx`
- Create: `frontend/src/pages/Settings.tsx`
- Create: `frontend/src/App.tsx`
- Create: `frontend/src/main.tsx`
- Test: `frontend/src/components/Sidebar.test.tsx`

- [ ] **Step 1: Write failing Sidebar test**

Create `frontend/src/components/Sidebar.test.tsx`:

```typescript
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { Sidebar } from './Sidebar'
import { AuthContext } from '../context/AuthContext'

const mockUser = { id: 1, email: 'admin@test.com', name: 'Admin', avatar_url: null, role: 'admin' as const }

function renderSidebar() {
  return render(
    <AuthContext.Provider value={{ user: mockUser, loading: false, setUser: () => {} }}>
      <MemoryRouter>
        <Sidebar />
      </MemoryRouter>
    </AuthContext.Provider>
  )
}

test('renders all nav links', () => {
  renderSidebar()
  expect(screen.getByText('Dashboard')).toBeInTheDocument()
  expect(screen.getByText('Assets')).toBeInTheDocument()
  expect(screen.getByText('Dependencies')).toBeInTheDocument()
  expect(screen.getByText('Intel Hub')).toBeInTheDocument()
  expect(screen.getByText('Settings')).toBeInTheDocument()
})

test('shows user email', () => {
  renderSidebar()
  expect(screen.getByText('Admin')).toBeInTheDocument()
})
```

- [ ] **Step 2: Run to confirm failure**

```bash
cd frontend
npm test
```

Expected: Module not found — `./Sidebar`.

- [ ] **Step 3: Export AuthContext from `frontend/src/context/AuthContext.tsx`**

Add this line to the existing file (after the `AuthContext` const declaration):

```typescript
export { AuthContext }
```

The existing `createContext` call should already assign to `AuthContext`. Just ensure it's exported.

- [ ] **Step 4: Create `frontend/src/components/Sidebar.tsx`**

```typescript
import { NavLink } from 'react-router-dom'
import { useAuth } from '../context/AuthContext'

const navItems = [
  { to: '/',            label: 'Dashboard',    icon: '⊞' },
  { to: '/assets',      label: 'Assets',       icon: '◈' },
  { to: '/dependencies',label: 'Dependencies', icon: '⬡' },
  { to: '/intel',       label: 'Intel Hub',    icon: '◎' },
  { to: '/settings',    label: 'Settings',     icon: '⚙' },
]

export function Sidebar() {
  const { user } = useAuth()

  return (
    <aside className="w-[200px] flex-shrink-0 bg-surface border-r border-surface-3 flex flex-col h-screen sticky top-0">
      {/* Logo */}
      <div className="px-4 py-4 border-b border-surface-3 flex items-center gap-2">
        <div className="w-7 h-7 bg-gradient-to-br from-indigo-500 to-purple-600 rounded-md flex items-center justify-center text-white font-black text-xs flex-shrink-0">
          C³
        </div>
        <div>
          <div className="text-slate-100 font-bold text-[13px] leading-tight">CISO Control</div>
          <div className="text-slate-500 text-[10px]">Center</div>
        </div>
      </div>

      {/* Nav */}
      <nav className="flex-1 p-2 flex flex-col gap-0.5">
        {navItems.map(({ to, label, icon }) => (
          <NavLink
            key={to}
            to={to}
            end={to === '/'}
            className={({ isActive }) =>
              `flex items-center gap-2 px-2.5 py-2 rounded-md text-[13px] transition-colors ${
                isActive
                  ? 'bg-indigo-950 text-accent font-semibold'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-surface-2'
              }`
            }
          >
            <span className="text-sm">{icon}</span>
            {label}
          </NavLink>
        ))}
      </nav>

      {/* User */}
      {user && (
        <div className="px-4 py-3 border-t border-surface-3 flex items-center gap-2">
          {user.avatar_url ? (
            <img src={user.avatar_url} alt="" className="w-7 h-7 rounded-full flex-shrink-0" />
          ) : (
            <div className="w-7 h-7 rounded-full bg-surface-3 flex items-center justify-center text-xs text-slate-400 flex-shrink-0">
              {user.name?.[0] ?? user.email[0]}
            </div>
          )}
          <div className="overflow-hidden">
            <div className="text-slate-200 text-[11px] font-semibold truncate">{user.name ?? user.email}</div>
            <div className="text-slate-500 text-[10px] capitalize">{user.role}</div>
          </div>
        </div>
      )}
    </aside>
  )
}
```

- [ ] **Step 5: Run Sidebar tests**

```bash
cd frontend
npm test
```

Expected: All tests pass.

- [ ] **Step 6: Create `frontend/src/components/Layout.tsx`**

```typescript
import { Outlet } from 'react-router-dom'
import { Sidebar } from './Sidebar'

export function Layout() {
  return (
    <div className="flex min-h-screen bg-surface">
      <Sidebar />
      <main className="flex-1 overflow-auto">
        <Outlet />
      </main>
    </div>
  )
}
```

- [ ] **Step 7: Create skeleton pages**

Create `frontend/src/pages/Dashboard.tsx`:

```typescript
export function Dashboard() {
  return (
    <div className="p-6">
      <h1 className="text-xl font-bold text-slate-100 mb-1">Dashboard</h1>
      <p className="text-slate-400 text-sm">Security posture overview</p>
      <div className="mt-6 grid grid-cols-4 gap-4">
        {['Critical', 'High', 'Medium', 'Assets'].map((label) => (
          <div key={label} className="bg-surface-2 rounded-lg p-4 border border-surface-3">
            <div className="text-2xl font-bold text-slate-100">—</div>
            <div className="text-xs text-slate-400 mt-1">{label}</div>
          </div>
        ))}
      </div>
    </div>
  )
}
```

Create `frontend/src/pages/Assets.tsx`:

```typescript
export function Assets() {
  return (
    <div className="p-6">
      <h1 className="text-xl font-bold text-slate-100 mb-1">Assets</h1>
      <p className="text-slate-400 text-sm">External-facing domains and IP ranges</p>
    </div>
  )
}
```

Create `frontend/src/pages/Dependencies.tsx`:

```typescript
export function Dependencies() {
  return (
    <div className="p-6">
      <h1 className="text-xl font-bold text-slate-100 mb-1">Dependencies</h1>
      <p className="text-slate-400 text-sm">Third-party library inventory</p>
    </div>
  )
}
```

Create `frontend/src/pages/Intel.tsx`:

```typescript
export function Intel() {
  return (
    <div className="p-6">
      <h1 className="text-xl font-bold text-slate-100 mb-1">Intel Hub</h1>
      <p className="text-slate-400 text-sm">Regulatory updates and cyber advisories</p>
    </div>
  )
}
```

Create `frontend/src/pages/Settings.tsx`:

```typescript
export function Settings() {
  return (
    <div className="p-6">
      <h1 className="text-xl font-bold text-slate-100 mb-1">Settings</h1>
      <p className="text-slate-400 text-sm">Scan frequency and integrations</p>
    </div>
  )
}
```

- [ ] **Step 8: Create `frontend/src/App.tsx`**

```typescript
import { Routes, Route, Navigate } from 'react-router-dom'
import { useAuth } from './context/AuthContext'
import { Layout } from './components/Layout'
import { Login } from './pages/Login'
import { Dashboard } from './pages/Dashboard'
import { Assets } from './pages/Assets'
import { Dependencies } from './pages/Dependencies'
import { Intel } from './pages/Intel'
import { Settings } from './pages/Settings'

function AuthGuard({ children }: { children: JSX.Element }) {
  const { user, loading } = useAuth()
  if (loading) return <div className="min-h-screen bg-surface flex items-center justify-center text-slate-400">Loading...</div>
  if (!user) return <Navigate to="/login" replace />
  return children
}

export function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route
        path="/"
        element={
          <AuthGuard>
            <Layout />
          </AuthGuard>
        }
      >
        <Route index element={<Dashboard />} />
        <Route path="assets" element={<Assets />} />
        <Route path="dependencies" element={<Dependencies />} />
        <Route path="intel" element={<Intel />} />
        <Route path="settings" element={<Settings />} />
      </Route>
    </Routes>
  )
}
```

- [ ] **Step 9: Create `frontend/src/main.tsx`**

```typescript
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import { AuthProvider } from './context/AuthContext'
import { App } from './App'
import './index.css'

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <BrowserRouter>
      <AuthProvider>
        <App />
      </AuthProvider>
    </BrowserRouter>
  </StrictMode>
)
```

- [ ] **Step 10: Run full frontend test suite**

```bash
cd frontend
npm test
```

Expected: All tests pass.

- [ ] **Step 11: Start dev server and verify UI renders**

```bash
# In one terminal:
cd backend && uvicorn app.main:app --reload

# In another terminal:
cd frontend && npm run dev
```

Open http://localhost:5173 — should redirect to `/login` and show the Google/Microsoft login buttons.

- [ ] **Step 12: Commit**

```bash
git add frontend/src/
git commit -m "feat: three-zone layout shell, sidebar navigation, skeleton pages"
```

---

## Self-Review

**Spec coverage check:**

| Spec section | Covered by task |
|---|---|
| Project structure (monorepo) | Task 1 |
| MySQL schema — all 7 tables | Task 3 |
| Alembic migrations | Task 4 |
| Soft deletes on assets | Task 7 (`deleted_at`) |
| FK RESTRICT on vulns/libraries | Tasks 3, 8 |
| Indexes on severity/status/is_outdated | Task 3 (via `__table_args__`) |
| REST API — /auth/* | Task 6 |
| REST API — /assets + scan trigger | Task 7 |
| REST API — /vulnerabilities | Task 8 |
| REST API — /libraries | Task 8 |
| REST API — /intel | Task 9 |
| REST API — /dashboard | Task 9 |
| REST API — /settings | Task 9 |
| Celery + Redis workers | Task 10 |
| Beat schedule (5 tasks) | Task 10 |
| OAuth2 auth (session + cookie) | Tasks 5, 6 |
| RBAC (admin/analyst) | Task 6 (`require_admin`) |
| First user → admin | *Gap — see note below* |
| Frontend scaffold | Task 11 |
| AuthContext + Login page | Task 12 |
| Three-zone layout + Sidebar | Task 13 |
| Skeleton pages | Task 13 |
| Dark theme | Task 11 (Tailwind config) |
| Docker Compose | Task 1 |

**Gap found — first user auto-promoted to admin:** Add this logic to `backend/app/auth/router.py` in the `/auth/callback` handler. Since the full OAuth2 callback is deferred to the Asset Scanning pillar spec, add a note to the stub:

In `backend/app/auth/router.py`, update the login stub to document this requirement:

```python
@router.get("/login")
async def login(provider: str):
    # NOTE: When implementing the full OAuth2 callback in the Auth pillar:
    # After upserting the user row, count existing users. If this is the
    # first user (count == 1 after insert), set role = UserRole.admin.
    if provider not in ("google", "microsoft"):
        raise HTTPException(status_code=400, detail="Invalid provider")
    return {"message": f"OAuth2 flow for {provider} — configure client credentials to enable"}
```

**Placeholder scan:** `workers/scans.py` and `workers/intel_tasks.py` contain stub implementations with comments marking where pillar-specific code goes. These are intentional — each pillar spec will flesh them out. Not a placeholder violation.

**Type consistency:** `AssetOut`, `VulnerabilityOut`, `LibraryOut`, `IntelAlertOut`, `UserOut` are all defined before use. `ScanJob` imported from `app.models.asset` consistently across dashboard and assets routers.

**One fix needed in `dashboard.py`:** The import `from app.models.scan_job import ScanJob` is wrong — `ScanJob` lives in `app.models.asset`. Fix:

In `backend/app/api/v1/dashboard.py`, remove the incorrect import line `from app.models.scan_job import ScanJob  # noqa — imported for activity` — `ScanJob` is already imported inside the `recent_activity` function body via `from app.models.asset import ScanJob`. That inline import is correct and sufficient.
