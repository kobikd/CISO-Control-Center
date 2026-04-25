# Domain Recon & Vendor CRUD Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add admin-only vendor add/delete, a real domain inventory UI on `/assets`, and a web reconnaissance scanner that fetches each domain and persists vendor detections (auto-creating tier_3 vendors on first hit).

**Architecture:** New `vendor_detections` table joined to `vendors` (CASCADE) and `assets` (CASCADE). New `app/scanning/web_recon.py` scanner module reads a hand-curated `web_fingerprints.yaml` catalog, fetches each domain via `httpx` + a side-channel TLS handshake, parses HTML with `BeautifulSoup` + `SoupStrainer`, and upserts detections. New `workers/web_recon.py` Celery task on a `recon` queue runs on add, on demand (`POST /assets/{id}/scan`), and on a weekly Monday-03:00 beat. Frontend gains add/delete modals on `/vendors`, a real `/assets` table with status polling, and an asset-detail drawer that surfaces raw signal evidence per detection.

**Tech Stack:** Python 3.12 / FastAPI / SQLAlchemy 2.0 (async) / Celery 5 / Redis / MySQL 8 / Alembic / `httpx` / `beautifulsoup4` + `lxml` / React 18 / Vite / Vitest / Tailwind.

**Spec:** `docs/superpowers/specs/2026-04-25-domain-recon-and-vendor-crud-design.md`

---

## File Map

### New backend files
- `backend/app/models/detection.py` — `VendorDetection` + `DetectionSignalType`
- `backend/app/schemas/detection.py` — output shapes for `/assets/{id}/detections`
- `backend/app/scanning/web_recon.py` — observation collection + matcher + persistence
- `backend/app/scanning/web_fingerprints.yaml` — curated fingerprint catalog
- `backend/app/scanning/fingerprint_loader.py` — YAML → compiled signals
- `backend/app/services/__init__.py`, `backend/app/services/scan_dispatch.py` — dispatcher between API and Celery
- `backend/workers/web_recon.py` — Celery task + weekly fan-out
- `backend/alembic/versions/<id>_vendor_detections_and_web_recon.py`
- `backend/tests/test_vendors_create.py`
- `backend/tests/test_vendors_delete.py`
- `backend/tests/test_fingerprint_loader.py`
- `backend/tests/test_web_recon_match.py`
- `backend/tests/test_web_recon_observation.py`
- `backend/tests/test_scan_dispatch.py`
- `backend/tests/integration/test_web_recon_e2e.py`
- `backend/tests/integration/test_assets_scan_endpoint.py`
- `backend/tests/integration/test_assets_detections_endpoint.py`
- `backend/tests/integration/test_vendor_delete_force.py`

### Modified backend files
- `backend/requirements.txt` — `httpx[http2]`, `beautifulsoup4`, `lxml`
- `backend/app/models/asset.py` — add `web_recon` to `ScanJobType`
- `backend/app/models/__init__.py` — re-export `VendorDetection`, `DetectionSignalType`
- `backend/app/schemas/vendor.py` — add `VendorCreate`, `VendorBlastRadius`
- `backend/app/api/v1/vendors.py` — `POST /vendors`, `DELETE /vendors/{id}`
- `backend/app/api/v1/assets.py` — fix scan trigger; add `/detections`; auto-trigger on create
- `backend/workers/celery_app.py` — `recon` queue, beat entry, include `workers.web_recon`

### New frontend files
- `frontend/src/api/assets.ts` — full assets API client
- `frontend/src/components/vendors/AddVendorModal.tsx` (+ `.test.tsx`)
- `frontend/src/components/vendors/VendorDeleteDialog.tsx` (+ `.test.tsx`)
- `frontend/src/components/assets/AssetTable.tsx` (+ `.test.tsx`)
- `frontend/src/components/assets/AddDomainModal.tsx` (+ `.test.tsx`)
- `frontend/src/components/assets/AssetDetailDrawer.tsx` (+ `.test.tsx`)
- `frontend/src/components/assets/ScanStatusPill.tsx`

### Modified frontend files
- `frontend/src/api/vendors.ts` — `createVendor`, `deleteVendor`, `VendorCreateInput`, `BlastRadius`
- `frontend/src/pages/Vendors.tsx` — wire AddVendor button + per-row delete
- `frontend/src/pages/Assets.tsx` — full rewrite from stub to list + drawer

---

## Phase 1 — Foundation (deps, model, migration)

### Task 1: Add Python deps for web recon

**Files:**
- Modify: `backend/requirements.txt`

- [ ] **Step 1: Add three lines**

Edit `backend/requirements.txt` — append to end of file:

```
beautifulsoup4>=4.12.0
lxml>=5.2.0
```

(`httpx>=0.27.0` is already present.)

- [ ] **Step 2: Install in the running container**

```bash
docker compose exec backend pip install -r requirements.txt
```

Expected: bs4 + lxml install cleanly.

- [ ] **Step 3: Commit**

```bash
git add backend/requirements.txt
git commit -m "deps: bs4 + lxml for web reconnaissance"
```

---

### Task 2: Add `web_recon` to `ScanJobType` enum

**Files:**
- Modify: `backend/app/models/asset.py:32-36`
- Test: `backend/tests/test_assets.py` (existing)

- [ ] **Step 1: Write the failing test**

Append to `backend/tests/test_assets.py`:

```python
def test_scan_job_type_includes_web_recon():
    from app.models.asset import ScanJobType
    assert ScanJobType.web_recon.value == "web_recon"
```

- [ ] **Step 2: Run test to verify it fails**

```bash
docker compose exec backend pytest tests/test_assets.py::test_scan_job_type_includes_web_recon -v
```

Expected: FAIL with `AttributeError: web_recon`.

- [ ] **Step 3: Add the enum value**

Edit `backend/app/models/asset.py` — change the `ScanJobType` class (around line 32):

```python
class ScanJobType(str, enum.Enum):
    vuln_scan = "vuln_scan"
    sca = "sca"
    ssl_check = "ssl_check"
    web_recon = "web_recon"
```

- [ ] **Step 4: Run test to verify it passes**

```bash
docker compose exec backend pytest tests/test_assets.py::test_scan_job_type_includes_web_recon -v
```

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/app/models/asset.py backend/tests/test_assets.py
git commit -m "models: add web_recon to ScanJobType"
```

---

### Task 3: `VendorDetection` model + `DetectionSignalType` enum

**Files:**
- Create: `backend/app/models/detection.py`
- Modify: `backend/app/models/__init__.py`
- Test: `backend/tests/integration/test_detection_model.py`

- [ ] **Step 1: Write the failing test**

Create `backend/tests/integration/test_detection_model.py`:

```python
import pytest
from datetime import datetime
from sqlalchemy import select
from app.models.detection import VendorDetection, DetectionSignalType
from app.models.vendor import Vendor, VendorCriticality
from app.models.asset import Asset, AssetType, AssetStatus


@pytest.mark.asyncio
async def test_vendor_detection_persists_with_unique_constraint(mysql_db):
    db = mysql_db
    asset = Asset(name="x", url="https://x.local", type=AssetType.domain, status=AssetStatus.active, scan_interval_hours=24)
    vendor = Vendor(slug="cf", name="Cloudflare", criticality=VendorCriticality.tier_1)
    db.add_all([asset, vendor])
    await db.flush()

    d1 = VendorDetection(
        asset_id=asset.id, vendor_id=vendor.id,
        signal_type=DetectionSignalType.header,
        signal_value="cf-ray: 8a1f3c",
        first_seen_at=datetime.utcnow(), last_seen_at=datetime.utcnow(),
    )
    db.add(d1)
    await db.commit()

    rows = (await db.execute(select(VendorDetection))).scalars().all()
    assert len(rows) == 1
    assert rows[0].signal_type == DetectionSignalType.header


@pytest.mark.asyncio
async def test_vendor_detection_cascades_on_vendor_delete(mysql_db):
    db = mysql_db
    asset = Asset(name="x2", url="https://x2.local", type=AssetType.domain, status=AssetStatus.active, scan_interval_hours=24)
    vendor = Vendor(slug="cf2", name="Cloudflare2", criticality=VendorCriticality.tier_1)
    db.add_all([asset, vendor])
    await db.flush()
    db.add(VendorDetection(
        asset_id=asset.id, vendor_id=vendor.id,
        signal_type=DetectionSignalType.tls_issuer, signal_value="Cloudflare, Inc.",
        first_seen_at=datetime.utcnow(), last_seen_at=datetime.utcnow(),
    ))
    await db.commit()

    await db.delete(vendor)
    await db.commit()
    rows = (await db.execute(select(VendorDetection))).scalars().all()
    assert rows == []
```

- [ ] **Step 2: Run test to verify it fails**

```bash
docker compose exec backend pytest tests/integration/test_detection_model.py -v
```

Expected: FAIL — `ModuleNotFoundError: app.models.detection`.

- [ ] **Step 3: Create the model**

Create `backend/app/models/detection.py`:

```python
import enum
from datetime import datetime
from sqlalchemy import (
    BigInteger, Integer, String, Enum, TIMESTAMP, ForeignKey, Index, UniqueConstraint,
)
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


class DetectionSignalType(str, enum.Enum):
    header = "header"
    tls_issuer = "tls_issuer"
    script_src = "script_src"
    cookie = "cookie"
    link_href = "link_href"


class VendorDetection(Base):
    __tablename__ = "vendor_detections"
    __table_args__ = (
        UniqueConstraint(
            "asset_id", "vendor_id", "signal_type", "signal_value",
            name="uq_detection_asset_vendor_signal",
        ),
        Index("ix_detection_asset", "asset_id"),
        Index("ix_detection_vendor", "vendor_id"),
    )

    id: Mapped[int] = mapped_column(BigIntegerPK, primary_key=True, autoincrement=True)
    asset_id: Mapped[int] = mapped_column(
        BigIntegerPK, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    vendor_id: Mapped[int] = mapped_column(
        BigIntegerPK, ForeignKey("vendors.id", ondelete="CASCADE"), nullable=False
    )
    signal_type: Mapped[DetectionSignalType] = mapped_column(
        Enum(DetectionSignalType), nullable=False
    )
    signal_value: Mapped[str] = mapped_column(String(512), nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(TIMESTAMP, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(TIMESTAMP, nullable=False)
```

- [ ] **Step 4: Re-export from `app.models`**

Edit `backend/app/models/__init__.py` — add the import + names:

```python
from app.models.detection import VendorDetection, DetectionSignalType
```

And append `"VendorDetection", "DetectionSignalType",` to `__all__`.

- [ ] **Step 5: Run tests to verify they pass**

```bash
docker compose exec backend pytest tests/integration/test_detection_model.py -v
```

Expected: 2 PASS.

- [ ] **Step 6: Commit**

```bash
git add backend/app/models/detection.py backend/app/models/__init__.py backend/tests/integration/test_detection_model.py
git commit -m "models: VendorDetection + DetectionSignalType"
```

---

### Task 4: Alembic migration for `vendor_detections` + `web_recon` enum value

**Files:**
- Create: `backend/alembic/versions/<auto-id>_vendor_detections_and_web_recon.py`

- [ ] **Step 1: Generate the migration skeleton**

```bash
docker compose exec backend alembic revision -m "vendor_detections and web_recon"
```

Note the new revision ID printed; it should auto-set `down_revision = '21ecbd24fde1'`.

- [ ] **Step 2: Replace generated body with explicit upgrade/downgrade**

Open the new file under `backend/alembic/versions/` and replace `upgrade()` / `downgrade()` with:

```python
def upgrade() -> None:
    # Extend ScanJobType enum on scan_jobs.type to include web_recon.
    op.execute(
        "ALTER TABLE scan_jobs MODIFY COLUMN type "
        "ENUM('vuln_scan','sca','ssl_check','web_recon') NOT NULL"
    )

    op.create_table(
        "vendor_detections",
        sa.Column("id", sa.BigInteger(), autoincrement=True, primary_key=True, nullable=False),
        sa.Column(
            "asset_id", sa.BigInteger(),
            sa.ForeignKey("assets.id", ondelete="CASCADE"), nullable=False,
        ),
        sa.Column(
            "vendor_id", sa.BigInteger(),
            sa.ForeignKey("vendors.id", ondelete="CASCADE"), nullable=False,
        ),
        sa.Column(
            "signal_type",
            sa.Enum("header", "tls_issuer", "script_src", "cookie", "link_href",
                    name="detectionsignaltype"),
            nullable=False,
        ),
        sa.Column("signal_value", sa.String(length=512), nullable=False),
        sa.Column("first_seen_at", sa.TIMESTAMP(), nullable=False),
        sa.Column("last_seen_at", sa.TIMESTAMP(), nullable=False),
        sa.UniqueConstraint(
            "asset_id", "vendor_id", "signal_type", "signal_value",
            name="uq_detection_asset_vendor_signal",
        ),
    )
    op.create_index("ix_detection_asset", "vendor_detections", ["asset_id"])
    op.create_index("ix_detection_vendor", "vendor_detections", ["vendor_id"])


def downgrade() -> None:
    op.drop_index("ix_detection_vendor", table_name="vendor_detections")
    op.drop_index("ix_detection_asset", table_name="vendor_detections")
    op.drop_table("vendor_detections")
    op.execute(
        "ALTER TABLE scan_jobs MODIFY COLUMN type "
        "ENUM('vuln_scan','sca','ssl_check') NOT NULL"
    )
```

- [ ] **Step 3: Apply the migration**

```bash
docker compose exec backend alembic upgrade head
```

Expected: "Running upgrade 21ecbd24fde1 -> <new-id>" with no errors.

- [ ] **Step 4: Verify tables**

```bash
docker compose exec mysql mysql -uccc -pccc ccc -e "SHOW TABLES LIKE 'vendor_detections'; SHOW COLUMNS FROM scan_jobs;"
```

Expected: `vendor_detections` listed; `scan_jobs.type` column shows `enum('vuln_scan','sca','ssl_check','web_recon')`.

- [ ] **Step 5: Commit**

```bash
git add backend/alembic/versions/
git commit -m "migration: vendor_detections table + web_recon enum value"
```

---

## Phase 2 — Schemas

### Task 5: `VendorCreate` + `VendorBlastRadius` schemas

**Files:**
- Modify: `backend/app/schemas/vendor.py`
- Test: `backend/tests/test_vendor_schemas.py` (existing)

- [ ] **Step 1: Write the failing test**

Append to `backend/tests/test_vendor_schemas.py`:

```python
import pytest
from pydantic import ValidationError
from app.schemas.vendor import VendorCreate, VendorBlastRadius


def test_vendor_create_accepts_valid_slug():
    v = VendorCreate(name="Stripe", slug="stripe", criticality="tier_1")
    assert v.slug == "stripe"


def test_vendor_create_rejects_invalid_slug():
    with pytest.raises(ValidationError):
        VendorCreate(name="X", slug="Bad Slug!")


def test_vendor_create_defaults_criticality():
    v = VendorCreate(name="x", slug="x")
    assert v.criticality.value == "tier_3"


def test_blast_radius_shape():
    br = VendorBlastRadius(libraries=12, detections=3)
    assert br.libraries == 12 and br.detections == 3
```

- [ ] **Step 2: Run tests to verify failure**

```bash
docker compose exec backend pytest tests/test_vendor_schemas.py -v
```

Expected: FAIL — `ImportError: cannot import name 'VendorCreate'`.

- [ ] **Step 3: Add the schemas**

Edit `backend/app/schemas/vendor.py` — append:

```python
import re
from pydantic import field_validator

_SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")


class VendorCreate(BaseModel):
    name: str
    slug: str
    website: str | None = None
    criticality: VendorCriticality = VendorCriticality.tier_3

    @field_validator("slug")
    @classmethod
    def _slug_format(cls, v: str) -> str:
        if not _SLUG_RE.match(v):
            raise ValueError("slug must be lowercase alphanumerics separated by hyphens")
        return v


class VendorBlastRadius(BaseModel):
    libraries: int
    detections: int
```

- [ ] **Step 4: Run tests to verify pass**

```bash
docker compose exec backend pytest tests/test_vendor_schemas.py -v
```

Expected: 4 PASS plus existing tests.

- [ ] **Step 5: Commit**

```bash
git add backend/app/schemas/vendor.py backend/tests/test_vendor_schemas.py
git commit -m "schemas: VendorCreate (slug-validated) + VendorBlastRadius"
```

---

### Task 6: Detection output schemas

**Files:**
- Create: `backend/app/schemas/detection.py`
- Test: `backend/tests/test_detection_schemas.py`

- [ ] **Step 1: Write the failing test**

Create `backend/tests/test_detection_schemas.py`:

```python
from datetime import datetime
from app.schemas.detection import SignalOut, VendorDetectionsGroup


def test_signal_out_shape():
    s = SignalOut(type="header", value="cf-ray", first_seen_at=datetime.utcnow(), last_seen_at=datetime.utcnow())
    assert s.type == "header"


def test_group_shape():
    from app.schemas.vendor import VendorOut
    v = VendorOut(
        id=1, name="Cloudflare", slug="cf", website=None,
        criticality="tier_1", breach_status="none",
        breach_disclosed_at=None, breach_notes=None,
    )
    g = VendorDetectionsGroup(vendor=v, signals=[])
    assert g.vendor.slug == "cf"
```

- [ ] **Step 2: Run test to verify failure**

```bash
docker compose exec backend pytest tests/test_detection_schemas.py -v
```

Expected: FAIL — `ModuleNotFoundError: app.schemas.detection`.

- [ ] **Step 3: Create the schema**

Create `backend/app/schemas/detection.py`:

```python
from datetime import datetime
from pydantic import BaseModel
from app.schemas.vendor import VendorOut


class SignalOut(BaseModel):
    type: str
    value: str
    first_seen_at: datetime
    last_seen_at: datetime


class VendorDetectionsGroup(BaseModel):
    vendor: VendorOut
    signals: list[SignalOut]
```

- [ ] **Step 4: Run tests to verify pass**

```bash
docker compose exec backend pytest tests/test_detection_schemas.py -v
```

Expected: 2 PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/app/schemas/detection.py backend/tests/test_detection_schemas.py
git commit -m "schemas: SignalOut + VendorDetectionsGroup for asset detail drawer"
```

---

## Phase 3 — Vendor CRUD API

### Task 7: `POST /api/v1/vendors`

**Files:**
- Modify: `backend/app/api/v1/vendors.py`
- Test: `backend/tests/test_vendors_create.py`

- [ ] **Step 1: Write the failing test**

Create `backend/tests/test_vendors_create.py`:

```python
import pytest


@pytest.mark.asyncio
async def test_post_vendor_admin_creates(client, admin_token):
    client.cookies.set("session", admin_token)
    r = await client.post("/api/v1/vendors", json={
        "name": "Stripe", "slug": "stripe", "criticality": "tier_1",
    })
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["slug"] == "stripe" and body["criticality"] == "tier_1"


@pytest.mark.asyncio
async def test_post_vendor_requires_admin(client, db):
    # No cookie set → unauthenticated.
    r = await client.post("/api/v1/vendors", json={"name": "X", "slug": "x"})
    assert r.status_code == 401


@pytest.mark.asyncio
async def test_post_vendor_slug_conflict(client, admin_token, db):
    from app.models.vendor import Vendor, VendorCriticality
    db.add(Vendor(name="Pre-existing", slug="dup", criticality=VendorCriticality.tier_3))
    await db.commit()
    client.cookies.set("session", admin_token)
    r = await client.post("/api/v1/vendors", json={"name": "Other", "slug": "dup"})
    assert r.status_code == 409


@pytest.mark.asyncio
async def test_post_vendor_invalid_slug(client, admin_token):
    client.cookies.set("session", admin_token)
    r = await client.post("/api/v1/vendors", json={"name": "X", "slug": "Bad Slug!"})
    assert r.status_code == 422
```

- [ ] **Step 2: Run tests to verify failure**

```bash
docker compose exec backend pytest tests/test_vendors_create.py -v
```

Expected: 4 FAIL — endpoint doesn't exist (405 / 404).

- [ ] **Step 3: Add the endpoint**

Edit `backend/app/api/v1/vendors.py` — add `POST` handler:

```python
from sqlalchemy.exc import IntegrityError
from fastapi import status as http_status
from app.schemas.vendor import VendorCreate, VendorBlastRadius


@router.post("", response_model=VendorOut, status_code=http_status.HTTP_201_CREATED)
async def create_vendor(
    body: VendorCreate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_admin),
):
    v = Vendor(
        name=body.name, slug=body.slug, website=body.website,
        criticality=body.criticality,
    )
    db.add(v)
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        raise HTTPException(status_code=409, detail="vendor name or slug already exists")
    await db.refresh(v)
    return v
```

Also add the imports at top of file: `from sqlalchemy.exc import IntegrityError`, `from fastapi import status as http_status`, `from app.schemas.vendor import VendorCreate, VendorBlastRadius`.

- [ ] **Step 4: Run tests to verify pass**

```bash
docker compose exec backend pytest tests/test_vendors_create.py -v
```

Expected: 4 PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/app/api/v1/vendors.py backend/tests/test_vendors_create.py
git commit -m "api: POST /vendors (admin-only, 409 on slug conflict)"
```

---

### Task 8: `DELETE /api/v1/vendors/{id}` — empty + blast-radius 409

**Files:**
- Modify: `backend/app/api/v1/vendors.py`
- Test: `backend/tests/test_vendors_delete.py`

- [ ] **Step 1: Write the failing test**

Create `backend/tests/test_vendors_delete.py`:

```python
import pytest
from app.models.vendor import Vendor, VendorCriticality
from app.models.library import Library, Ecosystem, LicenseType
from app.models.asset import Asset, AssetType, AssetStatus


@pytest.mark.asyncio
async def test_delete_empty_vendor_returns_204(client, admin_token, db):
    v = Vendor(name="Solo", slug="solo", criticality=VendorCriticality.tier_3)
    db.add(v)
    await db.commit()
    client.cookies.set("session", admin_token)
    r = await client.delete(f"/api/v1/vendors/{v.id}")
    assert r.status_code == 204


@pytest.mark.asyncio
async def test_delete_vendor_with_libraries_returns_409_blast_radius(client, admin_token, db):
    v = Vendor(name="VendoR", slug="vendor", criticality=VendorCriticality.tier_3)
    db.add(v); await db.flush()
    a = Asset(name="a", url="https://a.local", type=AssetType.domain, status=AssetStatus.active, scan_interval_hours=24)
    db.add(a); await db.flush()
    db.add(Library(
        asset_id=a.id, name="lib1", ecosystem=Ecosystem.npm,
        current_version="1.0.0", license_type=LicenseType.mit, vendor_id=v.id,
    ))
    await db.commit()

    client.cookies.set("session", admin_token)
    r = await client.delete(f"/api/v1/vendors/{v.id}")
    assert r.status_code == 409
    body = r.json()
    assert body["blast_radius"]["libraries"] == 1
    assert body["blast_radius"]["detections"] == 0


@pytest.mark.asyncio
async def test_delete_vendor_requires_admin(client, db):
    v = Vendor(name="x", slug="x", criticality=VendorCriticality.tier_3)
    db.add(v); await db.commit()
    r = await client.delete(f"/api/v1/vendors/{v.id}")
    assert r.status_code == 401


@pytest.mark.asyncio
async def test_delete_missing_vendor_404(client, admin_token):
    client.cookies.set("session", admin_token)
    r = await client.delete("/api/v1/vendors/9999")
    assert r.status_code == 404
```

- [ ] **Step 2: Run tests to verify failure**

```bash
docker compose exec backend pytest tests/test_vendors_delete.py -v
```

Expected: 4 FAIL.

- [ ] **Step 3: Add the endpoint**

Append to `backend/app/api/v1/vendors.py`:

```python
from sqlalchemy import update
from app.models.detection import VendorDetection
from fastapi.responses import JSONResponse


@router.delete("/{vendor_id}")
async def delete_vendor(
    vendor_id: int,
    force: bool = False,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_admin),
):
    v = await db.get(Vendor, vendor_id)
    if not v:
        raise HTTPException(status_code=404, detail="Vendor not found")

    libs = (await db.execute(
        select(func.count()).select_from(Library).where(Library.vendor_id == vendor_id)
    )).scalar_one()
    detections = (await db.execute(
        select(func.count()).select_from(VendorDetection).where(VendorDetection.vendor_id == vendor_id)
    )).scalar_one()

    if (libs or detections) and not force:
        return JSONResponse(
            status_code=409,
            content={
                "detail": "vendor has references",
                "blast_radius": {"libraries": int(libs), "detections": int(detections)},
            },
        )

    if force:
        await db.execute(
            update(Library).where(Library.vendor_id == vendor_id).values(vendor_id=None)
        )
        # Detections cascade-delete via FK ON DELETE CASCADE.

    await db.delete(v)
    await db.commit()
    return Response(status_code=204)
```

Add the missing imports at top of file: `from fastapi import Response`.

- [ ] **Step 4: Run tests to verify pass**

```bash
docker compose exec backend pytest tests/test_vendors_delete.py -v
```

Expected: 4 PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/app/api/v1/vendors.py backend/tests/test_vendors_delete.py
git commit -m "api: DELETE /vendors/{id} with blast-radius 409"
```

---

### Task 9: `DELETE /api/v1/vendors/{id}?force=true` cascade

**Files:**
- Modify: `backend/tests/test_vendors_delete.py` (extend)

The endpoint code from Task 8 already handles `force=true`. This task just adds the explicit force-path tests.

- [ ] **Step 1: Add force-path tests**

Append to `backend/tests/test_vendors_delete.py`:

```python
@pytest.mark.asyncio
async def test_delete_vendor_force_nullifies_libraries(client, admin_token, db):
    v = Vendor(name="V", slug="v-force", criticality=VendorCriticality.tier_3)
    db.add(v); await db.flush()
    a = Asset(name="a-f", url="https://a-f.local", type=AssetType.domain, status=AssetStatus.active, scan_interval_hours=24)
    db.add(a); await db.flush()
    lib = Library(
        asset_id=a.id, name="lib", ecosystem=Ecosystem.npm,
        current_version="1.0.0", license_type=LicenseType.mit, vendor_id=v.id,
    )
    db.add(lib); await db.commit()

    client.cookies.set("session", admin_token)
    r = await client.delete(f"/api/v1/vendors/{v.id}?force=true")
    assert r.status_code == 204

    from sqlalchemy import select as _sel
    refreshed = (await db.execute(_sel(Library).where(Library.id == lib.id))).scalar_one()
    assert refreshed.vendor_id is None
```

- [ ] **Step 2: Run tests to verify pass**

```bash
docker compose exec backend pytest tests/test_vendors_delete.py -v
```

Expected: 5 PASS.

- [ ] **Step 3: Commit**

```bash
git add backend/tests/test_vendors_delete.py
git commit -m "test: vendor force-delete nullifies library FKs"
```

---

## Phase 4 — Fingerprint catalog & loader

### Task 10: `web_fingerprints.yaml` seed catalog

**Files:**
- Create: `backend/app/scanning/web_fingerprints.yaml`

- [ ] **Step 1: Create the catalog**

Create `backend/app/scanning/web_fingerprints.yaml`:

```yaml
# Curated v1 catalog. Each entry maps one vendor; signals are OR'd (any match registers a detection).
# `name` for a header signal is the header name (case-insensitive). All `pattern` fields are Python regex.

- vendor_slug: cloudflare
  vendor_name: Cloudflare
  criticality: tier_1
  signals:
    - { type: header, name: server, pattern: '^cloudflare' }
    - { type: header, name: cf-ray, pattern: '.+' }
    - { type: tls_issuer, pattern: 'Cloudflare,?\s*Inc' }

- vendor_slug: aws
  vendor_name: Amazon Web Services
  criticality: tier_1
  signals:
    - { type: header, name: server, pattern: 'AmazonS3|AwsCloudFront|awselb' }
    - { type: header, name: x-amz-request-id, pattern: '.+' }
    - { type: header, name: x-amz-cf-id, pattern: '.+' }
    - { type: tls_issuer, pattern: 'Amazon|AWS' }

- vendor_slug: fastly
  vendor_name: Fastly
  criticality: tier_1
  signals:
    - { type: header, name: x-served-by, pattern: 'cache-' }
    - { type: header, name: x-fastly-request-id, pattern: '.+' }
    - { type: header, name: server, pattern: 'Fastly' }

- vendor_slug: akamai
  vendor_name: Akamai
  criticality: tier_1
  signals:
    - { type: header, name: server, pattern: 'AkamaiGHost|AkamaiNetStorage' }
    - { type: header, name: x-akamai-transformed, pattern: '.+' }

- vendor_slug: stripe
  vendor_name: Stripe
  criticality: tier_1
  signals:
    - { type: script_src, pattern: 'https://js\.stripe\.com/' }
    - { type: cookie, pattern: '^__stripe_' }

- vendor_slug: paypal
  vendor_name: PayPal
  criticality: tier_1
  signals:
    - { type: script_src, pattern: 'paypal\.com/sdk/js' }
    - { type: script_src, pattern: 'www\.paypalobjects\.com' }

- vendor_slug: okta
  vendor_name: Okta
  criticality: tier_1
  signals:
    - { type: script_src, pattern: '\.okta\.com/' }
    - { type: cookie, pattern: '^okta_' }

- vendor_slug: auth0
  vendor_name: Auth0
  criticality: tier_1
  signals:
    - { type: script_src, pattern: 'cdn\.auth0\.com' }
    - { type: link_href, pattern: 'cdn\.auth0\.com' }

- vendor_slug: google-tag-manager
  vendor_name: Google Tag Manager
  criticality: tier_2
  signals:
    - { type: script_src, pattern: 'googletagmanager\.com/gtm\.js' }
    - { type: script_src, pattern: 'googletagmanager\.com/gtag/js' }

- vendor_slug: google-analytics
  vendor_name: Google Analytics
  criticality: tier_2
  signals:
    - { type: script_src, pattern: 'google-analytics\.com/analytics\.js' }
    - { type: script_src, pattern: 'googletagmanager\.com/gtag/js\?id=G-' }
    - { type: cookie, pattern: '^_ga' }

- vendor_slug: segment
  vendor_name: Segment
  criticality: tier_2
  signals:
    - { type: script_src, pattern: 'cdn\.segment\.com' }

- vendor_slug: mixpanel
  vendor_name: Mixpanel
  criticality: tier_2
  signals:
    - { type: script_src, pattern: 'cdn\.mxpnl\.com' }
    - { type: cookie, pattern: '^mp_' }

- vendor_slug: amplitude
  vendor_name: Amplitude
  criticality: tier_2
  signals:
    - { type: script_src, pattern: 'cdn\.amplitude\.com' }

- vendor_slug: hotjar
  vendor_name: Hotjar
  criticality: tier_2
  signals:
    - { type: script_src, pattern: 'static\.hotjar\.com' }
    - { type: cookie, pattern: '^_hj' }

- vendor_slug: datadog
  vendor_name: Datadog
  criticality: tier_2
  signals:
    - { type: script_src, pattern: 'datadoghq-browser-agent\.com' }
    - { type: script_src, pattern: 'browser-intake-datadoghq\.com' }

- vendor_slug: sentry
  vendor_name: Sentry
  criticality: tier_2
  signals:
    - { type: script_src, pattern: 'browser\.sentry-cdn\.com' }
    - { type: script_src, pattern: 'js\.sentry-cdn\.com' }

- vendor_slug: new-relic
  vendor_name: New Relic
  criticality: tier_2
  signals:
    - { type: script_src, pattern: 'js-agent\.newrelic\.com' }

- vendor_slug: intercom
  vendor_name: Intercom
  criticality: tier_2
  signals:
    - { type: script_src, pattern: 'widget\.intercom\.io' }
    - { type: cookie, pattern: '^intercom-' }

- vendor_slug: zendesk
  vendor_name: Zendesk
  criticality: tier_2
  signals:
    - { type: script_src, pattern: 'static\.zdassets\.com' }
    - { type: script_src, pattern: 'zendesk\.com/embeddable_framework' }

- vendor_slug: hubspot
  vendor_name: HubSpot
  criticality: tier_2
  signals:
    - { type: script_src, pattern: 'js\.hs-scripts\.com' }
    - { type: script_src, pattern: 'js\.hsforms\.net' }
    - { type: cookie, pattern: '^__hstc|^hubspotutk' }

- vendor_slug: salesforce
  vendor_name: Salesforce
  criticality: tier_1
  signals:
    - { type: script_src, pattern: 'salesforce\.com|force\.com' }

- vendor_slug: shopify
  vendor_name: Shopify
  criticality: tier_1
  signals:
    - { type: header, name: x-shopify-stage, pattern: '.+' }
    - { type: header, name: x-shardid, pattern: '.+' }
    - { type: script_src, pattern: 'cdn\.shopify\.com' }

- vendor_slug: cloudfront
  vendor_name: Amazon CloudFront
  criticality: tier_2
  signals:
    - { type: header, name: via, pattern: 'CloudFront' }
    - { type: header, name: x-amz-cf-pop, pattern: '.+' }

- vendor_slug: vercel
  vendor_name: Vercel
  criticality: tier_2
  signals:
    - { type: header, name: server, pattern: 'Vercel' }
    - { type: header, name: x-vercel-id, pattern: '.+' }

- vendor_slug: netlify
  vendor_name: Netlify
  criticality: tier_2
  signals:
    - { type: header, name: server, pattern: 'Netlify' }
    - { type: header, name: x-nf-request-id, pattern: '.+' }

- vendor_slug: github
  vendor_name: GitHub
  criticality: tier_2
  signals:
    - { type: header, name: server, pattern: 'GitHub\.com' }

- vendor_slug: typeform
  vendor_name: Typeform
  criticality: tier_3
  signals:
    - { type: script_src, pattern: 'embed\.typeform\.com' }

- vendor_slug: optimizely
  vendor_name: Optimizely
  criticality: tier_2
  signals:
    - { type: script_src, pattern: 'cdn\.optimizely\.com' }

- vendor_slug: launchdarkly
  vendor_name: LaunchDarkly
  criticality: tier_2
  signals:
    - { type: script_src, pattern: 'app\.launchdarkly\.com' }
    - { type: script_src, pattern: 'clientstream\.launchdarkly\.com' }

- vendor_slug: facebook-pixel
  vendor_name: Meta Pixel
  criticality: tier_3
  signals:
    - { type: script_src, pattern: 'connect\.facebook\.net.*fbevents\.js' }
```

- [ ] **Step 2: Commit**

```bash
git add backend/app/scanning/web_fingerprints.yaml
git commit -m "scanning: curated v1 web fingerprint catalog (30 vendors)"
```

---

### Task 11: Fingerprint loader

**Files:**
- Create: `backend/app/scanning/fingerprint_loader.py`
- Test: `backend/tests/test_fingerprint_loader.py`

- [ ] **Step 1: Write the failing test**

Create `backend/tests/test_fingerprint_loader.py`:

```python
from pathlib import Path
import pytest
from app.scanning.fingerprint_loader import load_fingerprints, FingerprintEntry, CompiledSignal


def _write_yaml(tmp_path: Path, body: str) -> Path:
    p = tmp_path / "fp.yaml"
    p.write_text(body)
    return p


def test_load_compiles_signals(tmp_path):
    path = _write_yaml(tmp_path, """
- vendor_slug: cf
  vendor_name: Cloudflare
  criticality: tier_1
  signals:
    - { type: header, name: server, pattern: '^cloudflare' }
    - { type: tls_issuer, pattern: 'Cloudflare' }
""")
    fps = load_fingerprints(path)
    assert len(fps) == 1
    fp = fps[0]
    assert isinstance(fp, FingerprintEntry)
    assert fp.vendor_slug == "cf" and fp.vendor_name == "Cloudflare"
    assert fp.criticality == "tier_1"
    assert len(fp.signals) == 2
    assert all(isinstance(s, CompiledSignal) for s in fp.signals)
    assert fp.signals[0].pattern.match("cloudflare-nginx")


def test_load_defaults_criticality_to_tier_3(tmp_path):
    path = _write_yaml(tmp_path, """
- vendor_slug: x
  vendor_name: X
  signals: [{ type: header, name: server, pattern: 'x' }]
""")
    fps = load_fingerprints(path)
    assert fps[0].criticality == "tier_3"


def test_load_rejects_unknown_signal_type(tmp_path):
    path = _write_yaml(tmp_path, """
- vendor_slug: x
  vendor_name: X
  signals: [{ type: bogus, pattern: 'x' }]
""")
    with pytest.raises(ValueError, match="signal type"):
        load_fingerprints(path)


def test_load_rejects_header_without_name(tmp_path):
    path = _write_yaml(tmp_path, """
- vendor_slug: x
  vendor_name: X
  signals: [{ type: header, pattern: 'x' }]
""")
    with pytest.raises(ValueError, match="header signal requires 'name'"):
        load_fingerprints(path)
```

- [ ] **Step 2: Run tests to verify failure**

```bash
docker compose exec backend pytest tests/test_fingerprint_loader.py -v
```

Expected: 4 FAIL — module doesn't exist.

- [ ] **Step 3: Create the loader**

Create `backend/app/scanning/fingerprint_loader.py`:

```python
from __future__ import annotations
from dataclasses import dataclass
from pathlib import Path
import re
import yaml

from app.models.detection import DetectionSignalType

_VALID_TYPES = {t.value for t in DetectionSignalType}


@dataclass(frozen=True)
class CompiledSignal:
    type: DetectionSignalType
    name: str | None       # only meaningful for type=header
    pattern: re.Pattern[str]


@dataclass(frozen=True)
class FingerprintEntry:
    vendor_slug: str
    vendor_name: str
    criticality: str
    signals: tuple[CompiledSignal, ...]


def load_fingerprints(path: str | Path) -> list[FingerprintEntry]:
    raw = yaml.safe_load(Path(path).read_text())
    out: list[FingerprintEntry] = []
    for entry in raw:
        slug = entry["vendor_slug"]
        name = entry["vendor_name"]
        criticality = entry.get("criticality", "tier_3")

        signals: list[CompiledSignal] = []
        for s in entry.get("signals", []):
            t = s["type"]
            if t not in _VALID_TYPES:
                raise ValueError(f"unknown signal type {t!r} for vendor {slug}")
            if t == "header" and not s.get("name"):
                raise ValueError(f"header signal requires 'name' (vendor {slug})")
            signals.append(CompiledSignal(
                type=DetectionSignalType(t),
                name=(s.get("name") or "").lower() or None,
                pattern=re.compile(s["pattern"], re.IGNORECASE),
            ))
        if not signals:
            raise ValueError(f"vendor {slug} has no signals")
        out.append(FingerprintEntry(
            vendor_slug=slug, vendor_name=name, criticality=criticality,
            signals=tuple(signals),
        ))
    return out


_DEFAULT_PATH = Path(__file__).parent / "web_fingerprints.yaml"


def load_default() -> list[FingerprintEntry]:
    return load_fingerprints(_DEFAULT_PATH)
```

- [ ] **Step 4: Run tests to verify pass**

```bash
docker compose exec backend pytest tests/test_fingerprint_loader.py -v
```

Expected: 4 PASS.

- [ ] **Step 5: Sanity-load the real catalog**

```bash
docker compose exec backend python -c "from app.scanning.fingerprint_loader import load_default; print(len(load_default()))"
```

Expected: prints `30` (or whatever count is in the YAML).

- [ ] **Step 6: Commit**

```bash
git add backend/app/scanning/fingerprint_loader.py backend/tests/test_fingerprint_loader.py
git commit -m "scanning: fingerprint YAML loader with regex compilation"
```

---

## Phase 5 — Web recon scanner

### Task 12: `RawObservation` + `Detection` dataclasses + matcher

**Files:**
- Create: `backend/app/scanning/web_recon.py` (start)
- Test: `backend/tests/test_web_recon_match.py`

- [ ] **Step 1: Write the failing test**

Create `backend/tests/test_web_recon_match.py`:

```python
from app.scanning.web_recon import RawObservation, match_fingerprints, Detection
from app.scanning.fingerprint_loader import FingerprintEntry, CompiledSignal
from app.models.detection import DetectionSignalType
import re


def _fp(slug, *signals):
    return FingerprintEntry(vendor_slug=slug, vendor_name=slug.title(), criticality="tier_3", signals=tuple(signals))


def _sig(t, pattern, name=None):
    return CompiledSignal(type=DetectionSignalType(t), name=name, pattern=re.compile(pattern, re.IGNORECASE))


def test_match_header():
    obs = RawObservation(
        headers=[("server", "cloudflare-nginx"), ("x-other", "v")],
        tls_issuer=None, script_srcs=[], link_hrefs=[], cookie_names=[],
    )
    fps = [_fp("cf", _sig("header", r"^cloudflare", name="server"))]
    assert match_fingerprints(obs, fps) == [
        Detection(vendor_slug="cf", signal_type=DetectionSignalType.header, signal_value="server: cloudflare-nginx"),
    ]


def test_match_first_signal_per_vendor_wins():
    obs = RawObservation(
        headers=[("server", "cloudflare"), ("cf-ray", "8a1f")],
        tls_issuer=None, script_srcs=[], link_hrefs=[], cookie_names=[],
    )
    fps = [_fp("cf",
        _sig("header", r"^cloudflare", name="server"),
        _sig("header", r".+",          name="cf-ray"),
    )]
    out = match_fingerprints(obs, fps)
    # First match per (vendor, signal_type) — we collect both because they're different signal_values
    assert len(out) == 2


def test_match_script_src():
    obs = RawObservation(
        headers=[], tls_issuer=None,
        script_srcs=["https://js.stripe.com/v3/"], link_hrefs=[], cookie_names=[],
    )
    fps = [_fp("stripe", _sig("script_src", r"https://js\.stripe\.com/"))]
    out = match_fingerprints(obs, fps)
    assert out and out[0].vendor_slug == "stripe"
    assert "js.stripe.com" in out[0].signal_value


def test_match_tls_issuer():
    obs = RawObservation(headers=[], tls_issuer="Cloudflare, Inc.",
                         script_srcs=[], link_hrefs=[], cookie_names=[])
    fps = [_fp("cf", _sig("tls_issuer", r"Cloudflare"))]
    out = match_fingerprints(obs, fps)
    assert out and out[0].signal_type == DetectionSignalType.tls_issuer


def test_match_cookie_name():
    obs = RawObservation(headers=[], tls_issuer=None, script_srcs=[], link_hrefs=[],
                         cookie_names=["__stripe_mid", "_ga"])
    fps = [_fp("stripe", _sig("cookie", r"^__stripe_"))]
    out = match_fingerprints(obs, fps)
    assert out and out[0].signal_value == "__stripe_mid"


def test_no_match_returns_empty():
    obs = RawObservation(headers=[("server", "nginx")], tls_issuer=None,
                         script_srcs=[], link_hrefs=[], cookie_names=[])
    fps = [_fp("cf", _sig("header", r"^cloudflare", name="server"))]
    assert match_fingerprints(obs, fps) == []
```

- [ ] **Step 2: Run tests to verify failure**

```bash
docker compose exec backend pytest tests/test_web_recon_match.py -v
```

Expected: 6 FAIL — module doesn't exist.

- [ ] **Step 3: Create the matcher**

Create `backend/app/scanning/web_recon.py`:

```python
from __future__ import annotations
from dataclasses import dataclass, field

from app.models.detection import DetectionSignalType
from app.scanning.fingerprint_loader import FingerprintEntry, CompiledSignal


@dataclass(frozen=True)
class RawObservation:
    headers: list[tuple[str, str]] = field(default_factory=list)
    tls_issuer: str | None = None
    script_srcs: list[str] = field(default_factory=list)
    link_hrefs: list[str] = field(default_factory=list)
    cookie_names: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Detection:
    vendor_slug: str
    signal_type: DetectionSignalType
    signal_value: str


def _match_signal(obs: RawObservation, sig: CompiledSignal) -> str | None:
    """Return the matching signal_value string, or None."""
    if sig.type is DetectionSignalType.header:
        for name, value in obs.headers:
            if name.lower() == sig.name and sig.pattern.search(value):
                return f"{name.lower()}: {value}"
        return None
    if sig.type is DetectionSignalType.tls_issuer:
        if obs.tls_issuer and sig.pattern.search(obs.tls_issuer):
            return obs.tls_issuer
        return None
    if sig.type is DetectionSignalType.script_src:
        for src in obs.script_srcs:
            if sig.pattern.search(src):
                return src
        return None
    if sig.type is DetectionSignalType.link_href:
        for href in obs.link_hrefs:
            if sig.pattern.search(href):
                return href
        return None
    if sig.type is DetectionSignalType.cookie:
        for name in obs.cookie_names:
            if sig.pattern.search(name):
                return name
        return None
    return None


def match_fingerprints(
    obs: RawObservation, fingerprints: list[FingerprintEntry],
) -> list[Detection]:
    """Run every fingerprint against the observation; collect all matches.

    Within one vendor + signal_type tier, the first matching signal_value wins
    (we don't emit multiple detections for the same (vendor, signal_type)).
    """
    detections: list[Detection] = []
    for fp in fingerprints:
        seen_types: set[DetectionSignalType] = set()
        for sig in fp.signals:
            if sig.type in seen_types:
                continue
            value = _match_signal(obs, sig)
            if value is not None:
                detections.append(Detection(
                    vendor_slug=fp.vendor_slug,
                    signal_type=sig.type,
                    signal_value=value,
                ))
                seen_types.add(sig.type)
    return detections
```

- [ ] **Step 4: Run tests to verify pass**

```bash
docker compose exec backend pytest tests/test_web_recon_match.py -v
```

Expected: 6 PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/app/scanning/web_recon.py backend/tests/test_web_recon_match.py
git commit -m "scanning: RawObservation + match_fingerprints with first-per-tier rule"
```

---

### Task 13: TLS issuer extraction helper

**Files:**
- Modify: `backend/app/scanning/web_recon.py`
- Test: `backend/tests/test_web_recon_observation.py`

- [ ] **Step 1: Write the failing test**

Create `backend/tests/test_web_recon_observation.py`:

```python
from app.scanning.web_recon import _extract_cn


def test_extract_cn_picks_cn_field():
    issuer = ((("organizationName", "Cloudflare, Inc."),), (("commonName", "Cloudflare Inc ECC CA-3"),))
    assert _extract_cn(issuer) == "Cloudflare Inc ECC CA-3"


def test_extract_cn_falls_back_to_org():
    issuer = ((("organizationName", "Let's Encrypt"),),)
    assert _extract_cn(issuer) == "Let's Encrypt"


def test_extract_cn_empty():
    assert _extract_cn(()) is None
```

- [ ] **Step 2: Run tests to verify failure**

```bash
docker compose exec backend pytest tests/test_web_recon_observation.py -v
```

Expected: 3 FAIL — `_extract_cn` undefined.

- [ ] **Step 3: Add the helper**

Append to `backend/app/scanning/web_recon.py`:

```python
def _extract_cn(issuer_rdns) -> str | None:
    """Pull commonName from a `getpeercert()['issuer']` tuple-of-RDN-tuples; fall back to organizationName."""
    cn: str | None = None
    org: str | None = None
    for rdn in issuer_rdns or ():
        for k, v in rdn:
            if k == "commonName":
                cn = v
            elif k == "organizationName" and org is None:
                org = v
    return cn or org
```

- [ ] **Step 4: Run tests to verify pass**

```bash
docker compose exec backend pytest tests/test_web_recon_observation.py -v
```

Expected: 3 PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/app/scanning/web_recon.py backend/tests/test_web_recon_observation.py
git commit -m "scanning: TLS issuer CN extraction helper"
```

---

### Task 14: HTTP + HTML observation builder

**Files:**
- Modify: `backend/app/scanning/web_recon.py`
- Modify: `backend/tests/test_web_recon_observation.py`

- [ ] **Step 1: Write the failing test**

Append to `backend/tests/test_web_recon_observation.py`:

```python
import httpx
import pytest
from app.scanning.web_recon import build_observation_from_response, parse_html_assets


def test_parse_html_assets_extracts_script_and_link():
    html = """
    <html><head>
      <script src="https://js.stripe.com/v3"></script>
      <script>inline</script>
      <link rel="stylesheet" href="https://cdn.example.com/x.css">
    </head><body><script src="//cdn.segment.com/analytics.js"></script></body></html>
    """
    scripts, links = parse_html_assets(html)
    assert "https://js.stripe.com/v3" in scripts
    assert "//cdn.segment.com/analytics.js" in scripts
    assert "https://cdn.example.com/x.css" in links


@pytest.mark.asyncio
async def test_build_observation_from_response_collects_headers_cookies_html():
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers=[
                ("server", "cloudflare-nginx"),
                ("cf-ray", "8a1f3c"),
                ("set-cookie", "__stripe_mid=abc; Path=/"),
                ("set-cookie", "_ga=GA1.2.x; Path=/"),
            ],
            content=b'<html><head><script src="https://js.stripe.com/v3"></script></head></html>',
        )
    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as http:
        resp = await http.get("https://x.local/")
    obs = build_observation_from_response(resp, tls_issuer=None)
    assert ("server", "cloudflare-nginx") in [(k.lower(), v) for k, v in obs.headers]
    assert "https://js.stripe.com/v3" in obs.script_srcs
    assert "__stripe_mid" in obs.cookie_names
    assert "_ga" in obs.cookie_names
```

- [ ] **Step 2: Run tests to verify failure**

```bash
docker compose exec backend pytest tests/test_web_recon_observation.py -v
```

Expected: 2 new FAIL.

- [ ] **Step 3: Implement the builder**

Append to `backend/app/scanning/web_recon.py`:

```python
import httpx
from bs4 import BeautifulSoup, SoupStrainer


_STRAINER = SoupStrainer(["script", "link"])


def parse_html_assets(body: str) -> tuple[list[str], list[str]]:
    """Return (script_srcs, link_hrefs) from the HTML body using a SoupStrainer for speed."""
    soup = BeautifulSoup(body, "lxml", parse_only=_STRAINER)
    scripts = [s.get("src") for s in soup.find_all("script") if s.get("src")]
    links = [l.get("href") for l in soup.find_all("link") if l.get("href")]
    return scripts, links


def _cookie_names_from_headers(headers: httpx.Headers) -> list[str]:
    names: list[str] = []
    for raw in headers.get_list("set-cookie"):
        # "name=value; Path=/; ..." — first `=` segment is the name.
        head = raw.split(";", 1)[0]
        name, _, _ = head.partition("=")
        name = name.strip()
        if name:
            names.append(name)
    return names


def build_observation_from_response(
    resp: httpx.Response, tls_issuer: str | None,
) -> RawObservation:
    headers: list[tuple[str, str]] = [(k, v) for k, v in resp.headers.multi_items()]
    body = resp.text or ""
    scripts, links = parse_html_assets(body) if body else ([], [])
    cookies = _cookie_names_from_headers(resp.headers)
    return RawObservation(
        headers=headers,
        tls_issuer=tls_issuer,
        script_srcs=scripts,
        link_hrefs=links,
        cookie_names=cookies,
    )
```

- [ ] **Step 4: Run tests to verify pass**

```bash
docker compose exec backend pytest tests/test_web_recon_observation.py -v
```

Expected: 5 PASS (3 from Task 13 + 2 new).

- [ ] **Step 5: Commit**

```bash
git add backend/app/scanning/web_recon.py backend/tests/test_web_recon_observation.py
git commit -m "scanning: HTTP + HTML observation builder (SoupStrainer-backed)"
```

---

### Task 15: TLS handshake helper (real socket, async-safe)

**Files:**
- Modify: `backend/app/scanning/web_recon.py`

This step has no unit test (it requires a live TLS endpoint); it's covered indirectly by the integration test in Task 19.

- [ ] **Step 1: Add the helper**

Append to `backend/app/scanning/web_recon.py`:

```python
import asyncio
import socket
import ssl
import logging
from urllib.parse import urlsplit

log = logging.getLogger(__name__)


def _fetch_tls_issuer_blocking(host: str, port: int = 443, timeout: float = 5.0) -> str | None:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
        return _extract_cn(cert.get("issuer", ()))
    except (OSError, ssl.SSLError) as e:
        log.warning("tls_handshake_failed host=%s err=%s", host, e)
        return None


async def fetch_tls_issuer(url: str) -> str | None:
    """For HTTPS URLs only; returns None silently on HTTP, on connect/handshake failure, or on cert errors."""
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        return None
    host = parts.hostname
    port = parts.port or 443
    return await asyncio.to_thread(_fetch_tls_issuer_blocking, host, port)
```

- [ ] **Step 2: Smoke-check with the real internet**

```bash
docker compose exec backend python -c "
import asyncio
from app.scanning.web_recon import fetch_tls_issuer
print(asyncio.run(fetch_tls_issuer('https://www.cloudflare.com/')))
"
```

Expected: prints something containing "Cloudflare" (skip if offline; the integration test in Task 19 also covers it).

- [ ] **Step 3: Commit**

```bash
git add backend/app/scanning/web_recon.py
git commit -m "scanning: TLS issuer side-channel handshake (async-safe)"
```

---

### Task 16: Vendor + detection persistence

**Files:**
- Modify: `backend/app/scanning/web_recon.py`
- Test: `backend/tests/integration/test_web_recon_persist.py`

- [ ] **Step 1: Write the failing test**

Create `backend/tests/integration/test_web_recon_persist.py`:

```python
import pytest
from datetime import datetime
from sqlalchemy import select
from app.models.detection import VendorDetection, DetectionSignalType
from app.models.vendor import Vendor, VendorCriticality
from app.models.asset import Asset, AssetType, AssetStatus
from app.scanning.web_recon import Detection, persist_detections


@pytest.mark.asyncio
async def test_persist_creates_vendor_when_missing(mysql_db):
    db = mysql_db
    a = Asset(name="x", url="https://x.local", type=AssetType.domain, status=AssetStatus.active, scan_interval_hours=24)
    db.add(a); await db.commit()
    detections = [Detection(
        vendor_slug="cf", signal_type=DetectionSignalType.header, signal_value="server: cloudflare-nginx",
    )]
    await persist_detections(
        db, asset_id=a.id, detections=detections,
        slug_to_meta={"cf": ("Cloudflare", "tier_1")},
    )
    vendors = (await db.execute(select(Vendor))).scalars().all()
    assert any(v.slug == "cf" and v.criticality == VendorCriticality.tier_1 for v in vendors)


@pytest.mark.asyncio
async def test_persist_upserts_last_seen_at(mysql_db):
    db = mysql_db
    a = Asset(name="y", url="https://y.local", type=AssetType.domain, status=AssetStatus.active, scan_interval_hours=24)
    db.add(a); await db.commit()
    detections = [Detection(
        vendor_slug="cf2", signal_type=DetectionSignalType.tls_issuer, signal_value="Cloudflare, Inc.",
    )]
    meta = {"cf2": ("Cloudflare2", "tier_2")}
    await persist_detections(db, asset_id=a.id, detections=detections, slug_to_meta=meta)
    rows1 = (await db.execute(select(VendorDetection))).scalars().all()
    assert len(rows1) == 1
    first_seen = rows1[0].first_seen_at

    # Re-run; should not duplicate.
    await persist_detections(db, asset_id=a.id, detections=detections, slug_to_meta=meta)
    rows2 = (await db.execute(select(VendorDetection))).scalars().all()
    assert len(rows2) == 1
    assert rows2[0].first_seen_at == first_seen
    assert rows2[0].last_seen_at >= rows2[0].first_seen_at
```

- [ ] **Step 2: Run tests to verify failure**

```bash
docker compose exec backend pytest tests/integration/test_web_recon_persist.py -v
```

Expected: 2 FAIL.

- [ ] **Step 3: Implement persistence**

Append to `backend/app/scanning/web_recon.py`:

```python
from datetime import datetime
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.detection import VendorDetection
from app.models.vendor import Vendor, VendorCriticality


async def _ensure_vendor(
    db: AsyncSession, slug: str, name: str, criticality: str,
) -> int:
    existing = (await db.execute(select(Vendor).where(Vendor.slug == slug))).scalar_one_or_none()
    if existing:
        return existing.id
    today = datetime.utcnow().date().isoformat()
    v = Vendor(
        slug=slug, name=name,
        criticality=VendorCriticality(criticality),
        breach_notes=f"auto-created by web recon on {today}",
    )
    db.add(v)
    await db.flush()
    return v.id


async def persist_detections(
    db: AsyncSession,
    asset_id: int,
    detections: list[Detection],
    slug_to_meta: dict[str, tuple[str, str]],
) -> None:
    """Upsert each detection, auto-creating its vendor if absent.

    `slug_to_meta` maps `vendor_slug -> (vendor_name, criticality)` from the YAML catalog;
    used only when a vendor row needs creating.
    """
    now = datetime.utcnow()
    for d in detections:
        meta = slug_to_meta.get(d.vendor_slug)
        if not meta:
            continue
        vendor_id = await _ensure_vendor(db, d.vendor_slug, meta[0], meta[1])

        existing = (await db.execute(
            select(VendorDetection).where(
                VendorDetection.asset_id == asset_id,
                VendorDetection.vendor_id == vendor_id,
                VendorDetection.signal_type == d.signal_type,
                VendorDetection.signal_value == d.signal_value,
            )
        )).scalar_one_or_none()
        if existing:
            await db.execute(
                update(VendorDetection)
                .where(VendorDetection.id == existing.id)
                .values(last_seen_at=now)
            )
        else:
            db.add(VendorDetection(
                asset_id=asset_id, vendor_id=vendor_id,
                signal_type=d.signal_type, signal_value=d.signal_value,
                first_seen_at=now, last_seen_at=now,
            ))
    await db.commit()
```

- [ ] **Step 4: Run tests to verify pass**

```bash
docker compose exec backend pytest tests/integration/test_web_recon_persist.py -v
```

Expected: 2 PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/app/scanning/web_recon.py backend/tests/integration/test_web_recon_persist.py
git commit -m "scanning: persist_detections with auto-vendor-create + upsert"
```

---

### Task 17: `run_web_recon_async` orchestration

**Files:**
- Modify: `backend/app/scanning/web_recon.py`
- Test: `backend/tests/integration/test_web_recon_e2e.py`

- [ ] **Step 1: Write the failing test**

Create `backend/tests/integration/test_web_recon_e2e.py`:

```python
import pytest
import httpx
from sqlalchemy import select
from datetime import datetime
from app.models.detection import VendorDetection
from app.models.vendor import Vendor
from app.models.asset import Asset, AssetType, AssetStatus, ScanJob, ScanJobType, ScanJobStatus
from app.scanning.web_recon import run_web_recon_async


def _mock_handler(req: httpx.Request) -> httpx.Response:
    return httpx.Response(
        200,
        headers=[
            ("server", "cloudflare-nginx"),
            ("cf-ray", "8a1f3c"),
            ("set-cookie", "__stripe_mid=abc; Path=/"),
        ],
        content=b'<html><head><script src="https://js.stripe.com/v3"></script></head></html>',
    )


@pytest.mark.asyncio
async def test_run_web_recon_end_to_end(mysql_db):
    db = mysql_db
    a = Asset(name="x", url="http://x.local/", type=AssetType.domain,
              status=AssetStatus.active, scan_interval_hours=24)
    db.add(a); await db.commit()
    job = ScanJob(asset_id=a.id, type=ScanJobType.web_recon,
                  status=ScanJobStatus.pending, started_at=datetime.utcnow())
    db.add(job); await db.commit()

    transport = httpx.MockTransport(_mock_handler)
    async with httpx.AsyncClient(transport=transport) as http:
        await run_web_recon_async(db, http, asset_id=a.id, scan_job_id=job.id)

    refreshed_job = (await db.execute(select(ScanJob).where(ScanJob.id == job.id))).scalar_one()
    assert refreshed_job.status == ScanJobStatus.done

    vendors = {v.slug for v in (await db.execute(select(Vendor))).scalars().all()}
    assert {"cloudflare", "stripe"}.issubset(vendors)

    detections = (await db.execute(select(VendorDetection))).scalars().all()
    types = {d.signal_type.value for d in detections}
    assert "header" in types
    assert "script_src" in types
    assert "cookie" in types


@pytest.mark.asyncio
async def test_run_web_recon_skips_non_domain(mysql_db):
    db = mysql_db
    a = Asset(name="ip", ip_range="10.0.0.0/24", type=AssetType.cidr,
              status=AssetStatus.active, scan_interval_hours=24)
    db.add(a); await db.commit()
    job = ScanJob(asset_id=a.id, type=ScanJobType.web_recon,
                  status=ScanJobStatus.pending, started_at=datetime.utcnow())
    db.add(job); await db.commit()

    transport = httpx.MockTransport(lambda r: httpx.Response(200))
    async with httpx.AsyncClient(transport=transport) as http:
        await run_web_recon_async(db, http, asset_id=a.id, scan_job_id=job.id)

    refreshed = (await db.execute(select(ScanJob).where(ScanJob.id == job.id))).scalar_one()
    assert refreshed.status == ScanJobStatus.done
    assert "skipped" in (refreshed.error_message or "")
```

- [ ] **Step 2: Run tests to verify failure**

```bash
docker compose exec backend pytest tests/integration/test_web_recon_e2e.py -v
```

Expected: 2 FAIL — `run_web_recon_async` undefined.

- [ ] **Step 3: Add the orchestrator**

Append to `backend/app/scanning/web_recon.py`:

```python
from app.models.asset import Asset, AssetType, ScanJob, ScanJobStatus
from app.scanning.fingerprint_loader import FingerprintEntry, load_default

# Loaded once per process. Tests can monkeypatch _FINGERPRINTS for a curated set.
_FINGERPRINTS: list[FingerprintEntry] = []


def _fingerprints() -> list[FingerprintEntry]:
    global _FINGERPRINTS
    if not _FINGERPRINTS:
        _FINGERPRINTS = load_default()
    return _FINGERPRINTS


def _slug_meta(fps: list[FingerprintEntry]) -> dict[str, tuple[str, str]]:
    return {fp.vendor_slug: (fp.vendor_name, fp.criticality) for fp in fps}


async def run_web_recon_async(
    db: AsyncSession,
    http: httpx.AsyncClient,
    asset_id: int,
    scan_job_id: int,
) -> None:
    asset = await db.get(Asset, asset_id)
    job = await db.get(ScanJob, scan_job_id)
    if asset is None or job is None:
        raise ValueError(f"asset/job not found asset_id={asset_id} scan_job_id={scan_job_id}")

    if asset.type != AssetType.domain:
        job.status = ScanJobStatus.done
        job.error_message = "skipped: non-domain asset"
        job.completed_at = datetime.utcnow()
        await db.commit()
        return

    job.status = ScanJobStatus.running
    job.started_at = job.started_at or datetime.utcnow()
    await db.commit()

    try:
        url = asset.url or ""
        if not url:
            raise ValueError("asset.url is empty")

        resp = await http.get(url, follow_redirects=True, timeout=10.0,
                              headers={"User-Agent": "CCC-Recon/0.1"})
        tls_issuer = await fetch_tls_issuer(url)
        obs = build_observation_from_response(resp, tls_issuer)
        fps = _fingerprints()
        detections = match_fingerprints(obs, fps)
        await persist_detections(db, asset_id=asset_id, detections=detections,
                                 slug_to_meta=_slug_meta(fps))

        asset.last_scan_at = datetime.utcnow()
        job.status = ScanJobStatus.done
        job.completed_at = datetime.utcnow()
        await db.commit()
    except Exception as e:
        job.status = ScanJobStatus.failed
        job.error_message = f"{type(e).__name__}: {e}"
        job.completed_at = datetime.utcnow()
        await db.commit()
        raise
```

- [ ] **Step 4: Run tests to verify pass**

```bash
docker compose exec backend pytest tests/integration/test_web_recon_e2e.py -v
```

Expected: 2 PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/app/scanning/web_recon.py backend/tests/integration/test_web_recon_e2e.py
git commit -m "scanning: run_web_recon_async orchestrator (skip non-domain, fail-safe error path)"
```

---

## Phase 6 — Celery wiring

### Task 18: Scan dispatcher service

**Files:**
- Create: `backend/app/services/__init__.py`
- Create: `backend/app/services/scan_dispatch.py`
- Test: `backend/tests/test_scan_dispatch.py`

- [ ] **Step 1: Write the failing test**

Create `backend/tests/test_scan_dispatch.py`:

```python
from unittest.mock import patch
from app.services.scan_dispatch import dispatch_scan
from app.models.asset import Asset, AssetType, AssetStatus, ScanJob, ScanJobType, ScanJobStatus


def _asset() -> Asset:
    return Asset(id=1, name="x", url="https://x.local", type=AssetType.domain,
                 status=AssetStatus.active, scan_interval_hours=24)


def test_dispatch_web_recon_calls_celery_task():
    job = ScanJob(id=42, asset_id=1, type=ScanJobType.web_recon, status=ScanJobStatus.pending)
    with patch("workers.web_recon.run_web_recon.delay") as delayed:
        dispatch_scan(job, _asset())
    delayed.assert_called_once_with(1, 42)


def test_dispatch_sca_calls_celery_task():
    job = ScanJob(id=43, asset_id=1, type=ScanJobType.sca, status=ScanJobStatus.pending)
    with patch("workers.scans.run_sca_scan.delay") as delayed:
        dispatch_scan(job, _asset())
    delayed.assert_called_once_with(1)


def test_dispatch_unknown_type_raises():
    import pytest
    job = ScanJob(id=44, asset_id=1, type=ScanJobType.ssl_check, status=ScanJobStatus.pending)
    with pytest.raises(ValueError, match="ssl_check"):
        dispatch_scan(job, _asset())
```

- [ ] **Step 2: Run tests to verify failure**

```bash
docker compose exec backend pytest tests/test_scan_dispatch.py -v
```

Expected: 3 FAIL — `app.services.scan_dispatch` doesn't exist.

- [ ] **Step 3: Implement**

Create `backend/app/services/__init__.py`:

```python
```

Create `backend/app/services/scan_dispatch.py`:

```python
from app.models.asset import Asset, ScanJob, ScanJobType


def dispatch_scan(scan_job: ScanJob, asset: Asset) -> None:
    """Hand a freshly-inserted ScanJob row off to its Celery task.

    Lives outside the API layer so route handlers don't import Celery directly
    (keeps them unit-testable without a broker).
    """
    if scan_job.type == ScanJobType.web_recon:
        from workers.web_recon import run_web_recon
        run_web_recon.delay(asset.id, scan_job.id)
    elif scan_job.type == ScanJobType.sca:
        from workers.scans import run_sca_scan
        run_sca_scan.delay(asset.id)
    else:
        raise ValueError(f"no dispatcher for {scan_job.type.value}")
```

The dispatch's `from workers.web_recon import run_web_recon` is lazy (inside the function body), so the module needs to exist *and* expose a `run_web_recon` attribute with a `.delay` callable for `unittest.mock.patch` to bind to. Create a tiny placeholder now; Task 19 replaces it with the real Celery task:

Create `backend/workers/web_recon.py`:

```python
# Placeholder — real Celery task is added in Task 19.
# This stub exists so `patch("workers.web_recon.run_web_recon.delay")` resolves.

class _Stub:
    def delay(self, *args, **kwargs):
        raise RuntimeError("placeholder run_web_recon called outside of a test mock")

run_web_recon = _Stub()
refresh_all_domains = _Stub()
```

- [ ] **Step 4: Run tests to verify pass**

```bash
docker compose exec backend pytest tests/test_scan_dispatch.py -v
```

Expected: 3 PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/app/services/ backend/workers/web_recon.py backend/tests/test_scan_dispatch.py
git commit -m "services: scan_dispatch.py routes ScanJob to Celery task"
```

---

### Task 19: `workers/web_recon.py` Celery task module

**Files:**
- Modify: `backend/workers/web_recon.py`
- Modify: `backend/workers/celery_app.py`

- [ ] **Step 1: Write the Celery module**

Replace the empty `backend/workers/web_recon.py` with:

```python
from __future__ import annotations
import asyncio
import logging
from datetime import datetime

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from workers.celery_app import celery_app
from app.database import AsyncSessionLocal
from app.models.asset import Asset, AssetType, ScanJob, ScanJobType, ScanJobStatus
from app.scanning.web_recon import run_web_recon_async

logger = logging.getLogger(__name__)


@celery_app.task(bind=True, name="workers.web_recon.run_web_recon")
def run_web_recon(self, asset_id: int, scan_job_id: int):
    async def _runner():
        async with AsyncSessionLocal() as db:
            async with httpx.AsyncClient() as http:
                await run_web_recon_async(db, http, asset_id=asset_id, scan_job_id=scan_job_id)

    asyncio.run(_runner())


@celery_app.task(name="workers.web_recon.refresh_all_domains")
def refresh_all_domains():
    """Enqueue run_web_recon for every active domain asset."""
    async def _enumerate_and_dispatch():
        async with AsyncSessionLocal() as db:
            assets = (await db.execute(
                select(Asset).where(
                    Asset.type == AssetType.domain,
                    Asset.deleted_at.is_(None),
                )
            )).scalars().all()
            for a in assets:
                job = ScanJob(asset_id=a.id, type=ScanJobType.web_recon,
                              status=ScanJobStatus.pending, started_at=datetime.utcnow())
                db.add(job)
                await db.commit()
                await db.refresh(job)
                run_web_recon.delay(a.id, job.id)
            return len(assets)

    n = asyncio.run(_enumerate_and_dispatch())
    logger.info("refresh_all_domains: enqueued %s domain scans", n)
```

- [ ] **Step 2: Wire into Celery app config**

Edit `backend/workers/celery_app.py`:

1. Change the `include` list to include `workers.web_recon`:

```python
celery_app = Celery(
    "ccc",
    broker=REDIS_URL,
    backend=REDIS_URL,
    include=["workers.scans", "workers.intel_tasks", "workers.web_recon"],
)
```

2. In `task_routes`, add:

```python
"workers.web_recon.*": {"queue": "recon"},
```

3. In `beat_schedule` (the second `update` call near the bottom), add:

```python
"refresh-web-recon-weekly": {
    "task": "workers.web_recon.refresh_all_domains",
    "schedule": crontab(minute=0, hour=3, day_of_week=1),  # Monday 03:00 UTC
},
```

- [ ] **Step 3: Update worker compose command**

Edit `docker-compose.yml` — change the `celery-worker` command from `-Q scans,intel` to:

```yaml
command: celery -A workers.celery_app worker -Q scans,intel,recon -l info
```

- [ ] **Step 4: Verify the task registers**

```bash
docker compose restart celery-worker celery-beat
docker compose logs --tail=50 celery-worker | grep -E "web_recon|Connected"
```

Expected: log lines mentioning `workers.web_recon.run_web_recon` and `workers.web_recon.refresh_all_domains` registered.

- [ ] **Step 5: Commit**

```bash
git add backend/workers/web_recon.py backend/workers/celery_app.py docker-compose.yml
git commit -m "workers: web_recon task + recon queue + weekly beat schedule"
```

---

## Phase 7 — API plumbing

### Task 20: Fix `POST /api/v1/assets/{id}/scan` to dispatch

**Files:**
- Modify: `backend/app/api/v1/assets.py:87-103`
- Test: `backend/tests/integration/test_assets_scan_endpoint.py`

- [ ] **Step 1: Write the failing test**

Create `backend/tests/integration/test_assets_scan_endpoint.py`:

```python
import pytest
from unittest.mock import patch
from app.models.asset import Asset, AssetType, AssetStatus


@pytest.mark.asyncio
async def test_post_scan_creates_job_and_dispatches(client, admin_token, mysql_db):
    db = mysql_db
    a = Asset(name="x", url="https://x.local", type=AssetType.domain,
              status=AssetStatus.active, scan_interval_hours=24)
    db.add(a); await db.commit()
    client.cookies.set("session", admin_token)

    with patch("app.api.v1.assets.dispatch_scan") as dispatch:
        r = await client.post(f"/api/v1/assets/{a.id}/scan")
    assert r.status_code == 202
    body = r.json()
    assert body["status"] == "pending" and "scan_job_id" in body
    dispatch.assert_called_once()


@pytest.mark.asyncio
async def test_post_scan_404_for_missing_asset(client, admin_token):
    client.cookies.set("session", admin_token)
    r = await client.post("/api/v1/assets/9999/scan")
    assert r.status_code == 404
```

- [ ] **Step 2: Run tests to verify failure**

```bash
docker compose exec backend pytest tests/integration/test_assets_scan_endpoint.py -v
```

Expected: 1 of 2 FAIL — the existing endpoint is missing the dispatch call.

- [ ] **Step 3: Wire the dispatcher into the route**

Edit `backend/app/api/v1/assets.py` — replace the `trigger_scan` function (lines ~87-103):

```python
from app.services.scan_dispatch import dispatch_scan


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

    job_type = ScanJobType.web_recon if asset.type == AssetType.domain else ScanJobType.sca
    job = ScanJob(asset_id=asset_id, type=job_type)
    db.add(job)
    await db.commit()
    await db.refresh(job)

    dispatch_scan(job, asset)
    return {"scan_job_id": job.id, "status": "pending"}
```

Also import `AssetType` at top: `from app.models.asset import Asset, AssetStatus, AssetType, ScanJob, ScanJobType`.

- [ ] **Step 4: Run tests to verify pass**

```bash
docker compose exec backend pytest tests/integration/test_assets_scan_endpoint.py -v
```

Expected: 2 PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/app/api/v1/assets.py backend/tests/integration/test_assets_scan_endpoint.py
git commit -m "api: POST /assets/{id}/scan now dispatches to Celery"
```

---

### Task 21: Auto-trigger scan on `POST /api/v1/assets` (domain only)

**Files:**
- Modify: `backend/app/api/v1/assets.py:29-39`
- Test: `backend/tests/integration/test_assets_scan_endpoint.py` (extend)

- [ ] **Step 1: Add the failing test**

Append to `backend/tests/integration/test_assets_scan_endpoint.py`:

```python
@pytest.mark.asyncio
async def test_post_asset_domain_auto_triggers_scan(client, admin_token):
    client.cookies.set("session", admin_token)
    with patch("app.api.v1.assets.dispatch_scan") as dispatch:
        r = await client.post("/api/v1/assets", json={
            "name": "auto", "url": "https://auto.local", "type": "domain",
        })
    assert r.status_code == 201
    dispatch.assert_called_once()


@pytest.mark.asyncio
async def test_post_asset_non_domain_no_auto_scan(client, admin_token):
    client.cookies.set("session", admin_token)
    with patch("app.api.v1.assets.dispatch_scan") as dispatch:
        r = await client.post("/api/v1/assets", json={
            "name": "ip", "ip_range": "10.0.0.0/24", "type": "cidr",
        })
    assert r.status_code == 201
    dispatch.assert_not_called()
```

- [ ] **Step 2: Run tests to verify failure**

```bash
docker compose exec backend pytest tests/integration/test_assets_scan_endpoint.py -v
```

Expected: the two new tests FAIL (dispatch never called).

- [ ] **Step 3: Add the side-effect**

Edit `backend/app/api/v1/assets.py` — replace `create_asset`:

```python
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

    if asset.type == AssetType.domain:
        job = ScanJob(asset_id=asset.id, type=ScanJobType.web_recon)
        db.add(job)
        await db.commit()
        await db.refresh(job)
        dispatch_scan(job, asset)

    return asset
```

- [ ] **Step 4: Run tests to verify pass**

```bash
docker compose exec backend pytest tests/integration/test_assets_scan_endpoint.py -v
```

Expected: 4 PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/app/api/v1/assets.py backend/tests/integration/test_assets_scan_endpoint.py
git commit -m "api: auto-enqueue web_recon on POST /assets for domain type"
```

---

### Task 22: `GET /api/v1/assets/{id}/detections` endpoint

**Files:**
- Modify: `backend/app/api/v1/assets.py`
- Test: `backend/tests/integration/test_assets_detections_endpoint.py`

- [ ] **Step 1: Write the failing test**

Create `backend/tests/integration/test_assets_detections_endpoint.py`:

```python
import pytest
from datetime import datetime
from app.models.vendor import Vendor, VendorCriticality
from app.models.detection import VendorDetection, DetectionSignalType
from app.models.asset import Asset, AssetType, AssetStatus


@pytest.mark.asyncio
async def test_get_detections_groups_by_vendor(client, admin_token, mysql_db):
    db = mysql_db
    a = Asset(name="x", url="https://x.local", type=AssetType.domain,
              status=AssetStatus.active, scan_interval_hours=24)
    cf = Vendor(slug="cf", name="Cloudflare", criticality=VendorCriticality.tier_1)
    st = Vendor(slug="st", name="Stripe", criticality=VendorCriticality.tier_1)
    db.add_all([a, cf, st]); await db.flush()
    now = datetime.utcnow()
    db.add_all([
        VendorDetection(asset_id=a.id, vendor_id=cf.id,
                        signal_type=DetectionSignalType.header,
                        signal_value="server: cloudflare", first_seen_at=now, last_seen_at=now),
        VendorDetection(asset_id=a.id, vendor_id=cf.id,
                        signal_type=DetectionSignalType.tls_issuer,
                        signal_value="Cloudflare, Inc.", first_seen_at=now, last_seen_at=now),
        VendorDetection(asset_id=a.id, vendor_id=st.id,
                        signal_type=DetectionSignalType.script_src,
                        signal_value="https://js.stripe.com/v3", first_seen_at=now, last_seen_at=now),
    ])
    await db.commit()
    client.cookies.set("session", admin_token)

    r = await client.get(f"/api/v1/assets/{a.id}/detections")
    assert r.status_code == 200
    body = r.json()
    by_slug = {g["vendor"]["slug"]: g for g in body}
    assert set(by_slug) == {"cf", "st"}
    assert len(by_slug["cf"]["signals"]) == 2
    assert len(by_slug["st"]["signals"]) == 1


@pytest.mark.asyncio
async def test_get_detections_404(client, admin_token):
    client.cookies.set("session", admin_token)
    r = await client.get("/api/v1/assets/9999/detections")
    assert r.status_code == 404
```

- [ ] **Step 2: Run tests to verify failure**

```bash
docker compose exec backend pytest tests/integration/test_assets_detections_endpoint.py -v
```

Expected: 2 FAIL.

- [ ] **Step 3: Add the endpoint**

Edit `backend/app/api/v1/assets.py` — add at the bottom:

```python
from collections import defaultdict
from app.models.detection import VendorDetection
from app.models.vendor import Vendor
from app.schemas.vendor import VendorOut
from app.schemas.detection import VendorDetectionsGroup, SignalOut


@router.get("/{asset_id}/detections", response_model=list[VendorDetectionsGroup])
async def list_asset_detections(
    asset_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    asset = (await db.execute(
        select(Asset).where(Asset.id == asset_id, Asset.deleted_at.is_(None))
    )).scalar_one_or_none()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")

    rows = (await db.execute(
        select(VendorDetection, Vendor)
        .join(Vendor, Vendor.id == VendorDetection.vendor_id)
        .where(VendorDetection.asset_id == asset_id)
    )).all()

    grouped: dict[int, list[VendorDetection]] = defaultdict(list)
    vendor_by_id: dict[int, Vendor] = {}
    for det, v in rows:
        grouped[v.id].append(det)
        vendor_by_id[v.id] = v

    return [
        VendorDetectionsGroup(
            vendor=VendorOut.model_validate(vendor_by_id[vid]),
            signals=[
                SignalOut(
                    type=d.signal_type.value,
                    value=d.signal_value,
                    first_seen_at=d.first_seen_at,
                    last_seen_at=d.last_seen_at,
                )
                for d in grouped[vid]
            ],
        )
        for vid in grouped
    ]
```

- [ ] **Step 4: Run tests to verify pass**

```bash
docker compose exec backend pytest tests/integration/test_assets_detections_endpoint.py -v
```

Expected: 2 PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/app/api/v1/assets.py backend/tests/integration/test_assets_detections_endpoint.py
git commit -m "api: GET /assets/{id}/detections grouped by vendor"
```

---

## Phase 8 — Frontend API clients

### Task 23: Extend `vendors.ts` with `createVendor` + `deleteVendor`

**Files:**
- Modify: `frontend/src/api/vendors.ts`

- [ ] **Step 1: Append types and functions**

Edit `frontend/src/api/vendors.ts` — append:

```typescript
export interface VendorCreateInput {
  name: string
  slug: string
  website?: string | null
  criticality?: VendorCriticality
}

export interface BlastRadius {
  libraries: number
  detections: number
}

export interface DeleteConflict {
  detail: string
  blast_radius: BlastRadius
}

export async function createVendor(input: VendorCreateInput): Promise<Vendor> {
  const { data } = await axios.post(`${base}/vendors`, input, { withCredentials: true })
  return data
}

export async function deleteVendor(id: number, force = false): Promise<DeleteConflict | null> {
  try {
    await axios.delete(`${base}/vendors/${id}`, {
      params: force ? { force: true } : {},
      withCredentials: true,
    })
    return null
  } catch (err: any) {
    if (err.response?.status === 409) {
      return err.response.data as DeleteConflict
    }
    throw err
  }
}
```

- [ ] **Step 2: Build and typecheck**

```bash
cd frontend && npm run build
```

Expected: build succeeds.

- [ ] **Step 3: Commit**

```bash
git add frontend/src/api/vendors.ts
git commit -m "frontend: vendors api — createVendor + deleteVendor (409 conflict shape)"
```

---

### Task 24: New `assets.ts` API client

**Files:**
- Create: `frontend/src/api/assets.ts`

- [ ] **Step 1: Create the module**

Create `frontend/src/api/assets.ts`:

```typescript
import { apiClient } from './client'
import type { Vendor, VendorCriticality } from './vendors'

export type AssetType = 'domain' | 'ip_range' | 'cidr'
export type AssetStatus = 'active' | 'paused' | 'error'
export type ScanJobType = 'vuln_scan' | 'sca' | 'ssl_check' | 'web_recon'
export type ScanJobStatus = 'pending' | 'running' | 'done' | 'failed'

export interface Asset {
  id: number
  name: string
  url: string | null
  ip_range: string | null
  type: AssetType
  status: AssetStatus
  scan_interval_hours: number
  last_scan_at: string | null
  next_scan_at: string | null
  created_at: string
}

export interface AssetCreateInput {
  name: string
  url?: string | null
  ip_range?: string | null
  type: AssetType
  scan_interval_hours?: number
}

export interface PaginatedAssets {
  data: Asset[]
  total: number
  page: number
  per_page: number
}

export interface ScanJobOut {
  id: number
  type: ScanJobType
  status: ScanJobStatus
  started_at: string | null
  completed_at: string | null
}

export interface SignalOut {
  type: 'header' | 'tls_issuer' | 'script_src' | 'cookie' | 'link_href'
  value: string
  first_seen_at: string
  last_seen_at: string
}

export interface VendorDetectionsGroup {
  vendor: Vendor & { criticality: VendorCriticality }
  signals: SignalOut[]
}

export async function listAssets(params: { page?: number; per_page?: number } = {}) {
  const { data } = await apiClient.get<PaginatedAssets>('/assets', { params })
  return data
}

export async function createAsset(input: AssetCreateInput) {
  const { data } = await apiClient.post<Asset>('/assets', input)
  return data
}

export async function deleteAsset(id: number) {
  await apiClient.delete(`/assets/${id}`)
}

export async function scanAsset(id: number) {
  const { data } = await apiClient.post<{ scan_job_id: number; status: string }>(`/assets/${id}/scan`)
  return data
}

export async function listScanJobs(id: number) {
  const { data } = await apiClient.get<{ data: ScanJobOut[] }>(`/assets/${id}/scan-jobs`)
  return data.data
}

export async function listDetections(id: number) {
  const { data } = await apiClient.get<VendorDetectionsGroup[]>(`/assets/${id}/detections`)
  return data
}
```

- [ ] **Step 2: Build and typecheck**

```bash
cd frontend && npm run build
```

Expected: success.

- [ ] **Step 3: Commit**

```bash
git add frontend/src/api/assets.ts
git commit -m "frontend: assets api client (CRUD + scan + scan-jobs + detections)"
```

---

## Phase 9 — Vendor frontend

### Task 25: `AddVendorModal` component (auto-slug, tests)

**Files:**
- Create: `frontend/src/components/vendors/AddVendorModal.tsx`
- Create: `frontend/src/components/vendors/AddVendorModal.test.tsx`

- [ ] **Step 1: Write the failing test**

Create `frontend/src/components/vendors/AddVendorModal.test.tsx`:

```typescript
import { render, screen, fireEvent } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, it, expect, vi } from 'vitest'
import { AddVendorModal } from './AddVendorModal'

vi.mock('../../api/vendors', () => ({
  createVendor: vi.fn(async (input) => ({ id: 1, ...input, breach_status: 'none' })),
}))

describe('AddVendorModal', () => {
  it('auto-generates slug from name until user touches slug', async () => {
    const user = userEvent.setup()
    render(<AddVendorModal open onClose={() => {}} onCreated={() => {}} />)
    const name = screen.getByLabelText(/name/i)
    const slug = screen.getByLabelText(/slug/i) as HTMLInputElement
    await user.type(name, 'Amazon Web Services')
    expect(slug.value).toBe('amazon-web-services')
    await user.type(slug, '!')         // user touches slug; value becomes 'amazon-web-services!' but...
    await user.clear(name)
    await user.type(name, 'Different Name')
    expect(slug.value).toBe('amazon-web-services!')   // slug not auto-overwritten after user touch
  })

  it('submits payload and calls onCreated', async () => {
    const user = userEvent.setup()
    const onCreated = vi.fn()
    render(<AddVendorModal open onClose={() => {}} onCreated={onCreated} />)
    await user.type(screen.getByLabelText(/name/i), 'Stripe')
    await user.click(screen.getByRole('radio', { name: /tier 1/i }))
    await user.click(screen.getByRole('button', { name: /add vendor/i }))
    expect(onCreated).toHaveBeenCalled()
  })
})
```

- [ ] **Step 2: Run tests to verify failure**

```bash
cd frontend && npm test -- AddVendorModal
```

Expected: FAIL — component doesn't exist.

- [ ] **Step 3: Create the component**

Create `frontend/src/components/vendors/AddVendorModal.tsx`:

```tsx
import { useState } from 'react'
import { createVendor, VendorCreateInput, VendorCriticality } from '../../api/vendors'

interface Props {
  open: boolean
  onClose: () => void
  onCreated: () => void
}

function slugify(s: string): string {
  return s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')
}

export function AddVendorModal({ open, onClose, onCreated }: Props) {
  const [name, setName] = useState('')
  const [slug, setSlug] = useState('')
  const [slugTouched, setSlugTouched] = useState(false)
  const [website, setWebsite] = useState('')
  const [criticality, setCriticality] = useState<VendorCriticality>('tier_3')
  const [error, setError] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)

  if (!open) return null

  function onNameChange(v: string) {
    setName(v)
    if (!slugTouched) setSlug(slugify(v))
  }

  function onSlugChange(v: string) {
    setSlug(v)
    setSlugTouched(true)
  }

  async function submit() {
    setError(null); setSubmitting(true)
    try {
      const payload: VendorCreateInput = {
        name, slug,
        website: website || null,
        criticality,
      }
      await createVendor(payload)
      onCreated()
      onClose()
    } catch (e: any) {
      const status = e.response?.status
      if (status === 409) setError('A vendor with that name or slug already exists.')
      else if (status === 422) setError('Slug must be lowercase letters, numbers, and hyphens.')
      else setError('Failed to create vendor.')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="fixed inset-0 z-40 flex items-center justify-center bg-black/60">
      <div className="bg-slate-950 border border-slate-800 rounded-lg p-5 w-[440px]">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-lg font-bold">Add Vendor</h2>
          <button onClick={onClose} className="text-slate-400 hover:text-slate-200">✕</button>
        </div>

        <label className="block text-xs text-slate-400 mb-1" htmlFor="vendor-name">Name</label>
        <input id="vendor-name" className="w-full bg-slate-900 border border-slate-800 rounded px-2 py-1.5 mb-3 text-sm"
               value={name} onChange={e => onNameChange(e.target.value)} />

        <label className="block text-xs text-slate-400 mb-1" htmlFor="vendor-slug">Slug</label>
        <input id="vendor-slug" className="w-full bg-slate-900 border border-slate-800 rounded px-2 py-1.5 mb-3 text-sm font-mono"
               value={slug} onChange={e => onSlugChange(e.target.value)} />

        <label className="block text-xs text-slate-400 mb-1" htmlFor="vendor-site">Website</label>
        <input id="vendor-site" className="w-full bg-slate-900 border border-slate-800 rounded px-2 py-1.5 mb-3 text-sm"
               value={website} onChange={e => setWebsite(e.target.value)} placeholder="https://..." />

        <fieldset className="mb-4">
          <legend className="text-xs text-slate-400 mb-1">Criticality</legend>
          {(['tier_1', 'tier_2', 'tier_3'] as VendorCriticality[]).map(t => (
            <label key={t} className="inline-flex items-center mr-3 text-sm">
              <input type="radio" name="crit" value={t} checked={criticality === t}
                     onChange={() => setCriticality(t)} className="mr-1" />
              {t === 'tier_1' ? 'Tier 1' : t === 'tier_2' ? 'Tier 2' : 'Tier 3'}
            </label>
          ))}
        </fieldset>

        {error && <p className="text-red-400 text-xs mb-2">{error}</p>}

        <div className="flex justify-end gap-2">
          <button onClick={onClose} className="text-slate-300 px-3 py-1.5 text-sm rounded">Cancel</button>
          <button onClick={submit} disabled={submitting || !name || !slug}
                  className="bg-indigo-700 hover:bg-indigo-600 text-white px-3 py-1.5 text-sm rounded disabled:opacity-50">
            Add Vendor
          </button>
        </div>
      </div>
    </div>
  )
}
```

- [ ] **Step 4: Run tests to verify pass**

```bash
cd frontend && npm test -- AddVendorModal
```

Expected: 2 PASS.

- [ ] **Step 5: Commit**

```bash
git add frontend/src/components/vendors/AddVendorModal.tsx frontend/src/components/vendors/AddVendorModal.test.tsx
git commit -m "frontend: AddVendorModal with auto-slug + tests"
```

---

### Task 26: `VendorDeleteDialog` component (force flow)

**Files:**
- Create: `frontend/src/components/vendors/VendorDeleteDialog.tsx`
- Create: `frontend/src/components/vendors/VendorDeleteDialog.test.tsx`

- [ ] **Step 1: Write the failing test**

Create `frontend/src/components/vendors/VendorDeleteDialog.test.tsx`:

```typescript
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, it, expect, vi } from 'vitest'
import { VendorDeleteDialog } from './VendorDeleteDialog'

const deleteVendor = vi.fn()
vi.mock('../../api/vendors', () => ({
  deleteVendor: (...args: any[]) => deleteVendor(...args),
}))

describe('VendorDeleteDialog', () => {
  it('deletes immediately when blast radius is zero', async () => {
    deleteVendor.mockResolvedValueOnce(null)
    const onDeleted = vi.fn()
    render(<VendorDeleteDialog vendor={{ id: 7, name: 'Solo' }} onClose={() => {}} onDeleted={onDeleted} />)
    await userEvent.click(screen.getByRole('button', { name: /delete/i }))
    expect(deleteVendor).toHaveBeenCalledWith(7, false)
    expect(onDeleted).toHaveBeenCalled()
  })

  it('escalates to force after 409', async () => {
    deleteVendor.mockResolvedValueOnce({ detail: 'has refs', blast_radius: { libraries: 12, detections: 3 } })
    deleteVendor.mockResolvedValueOnce(null)
    const onDeleted = vi.fn()
    render(<VendorDeleteDialog vendor={{ id: 7, name: 'Pop' }} onClose={() => {}} onDeleted={onDeleted} />)
    await userEvent.click(screen.getByRole('button', { name: /delete/i }))
    expect(await screen.findByText(/12 libraries/)).toBeInTheDocument()
    expect(screen.getByText(/3 detections/)).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: /delete anyway/i }))
    expect(deleteVendor).toHaveBeenLastCalledWith(7, true)
    expect(onDeleted).toHaveBeenCalled()
  })
})
```

- [ ] **Step 2: Run tests to verify failure**

```bash
cd frontend && npm test -- VendorDeleteDialog
```

Expected: 2 FAIL.

- [ ] **Step 3: Create the component**

Create `frontend/src/components/vendors/VendorDeleteDialog.tsx`:

```tsx
import { useState } from 'react'
import { deleteVendor, BlastRadius } from '../../api/vendors'

interface Props {
  vendor: { id: number; name: string }
  onClose: () => void
  onDeleted: () => void
}

export function VendorDeleteDialog({ vendor, onClose, onDeleted }: Props) {
  const [blastRadius, setBlastRadius] = useState<BlastRadius | null>(null)
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function tryDelete(force: boolean) {
    setSubmitting(true); setError(null)
    try {
      const conflict = await deleteVendor(vendor.id, force)
      if (conflict && !force) {
        setBlastRadius(conflict.blast_radius)
      } else {
        onDeleted()
        onClose()
      }
    } catch {
      setError('Delete failed.')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="fixed inset-0 z-40 flex items-center justify-center bg-black/60">
      <div className="bg-slate-950 border border-slate-800 rounded-lg p-5 w-[440px]">
        <h2 className="text-lg font-bold mb-2">Delete vendor "{vendor.name}"?</h2>

        {!blastRadius ? (
          <p className="text-sm text-slate-400 mb-4">This action is permanent.</p>
        ) : (
          <p className="text-sm text-amber-300 mb-4">
            This vendor maps to <strong>{blastRadius.libraries} libraries</strong> and{' '}
            <strong>{blastRadius.detections} detections</strong>. Deleting will orphan the
            libraries (they'll appear in Unmapped) and remove the detection rows.
          </p>
        )}

        {error && <p className="text-red-400 text-xs mb-2">{error}</p>}

        <div className="flex justify-end gap-2">
          <button onClick={onClose} className="text-slate-300 px-3 py-1.5 text-sm rounded">Cancel</button>
          <button onClick={() => tryDelete(blastRadius !== null)} disabled={submitting}
                  className="bg-red-700 hover:bg-red-600 text-white px-3 py-1.5 text-sm rounded">
            {blastRadius ? 'Delete anyway' : 'Delete'}
          </button>
        </div>
      </div>
    </div>
  )
}
```

- [ ] **Step 4: Run tests to verify pass**

```bash
cd frontend && npm test -- VendorDeleteDialog
```

Expected: 2 PASS.

- [ ] **Step 5: Commit**

```bash
git add frontend/src/components/vendors/VendorDeleteDialog.tsx frontend/src/components/vendors/VendorDeleteDialog.test.tsx
git commit -m "frontend: VendorDeleteDialog with blast-radius escalation"
```

---

### Task 27: Wire `AddVendor` button + delete trash icons into `Vendors.tsx`

**Files:**
- Modify: `frontend/src/pages/Vendors.tsx`
- Modify: `frontend/src/components/vendors/VendorTable.tsx`

- [ ] **Step 1: Add a delete-trash callback prop to VendorTable**

Open `frontend/src/components/vendors/VendorTable.tsx` and add an optional `onDelete?: (vendor: { id: number; name: string }) => void` prop. Render a small "🗑" button in a new rightmost column when `onDelete` is provided.

If the existing file doesn't allow this without significant rewriting, refer to the structure of the existing file (each row maps `rows`); add:

```tsx
{onDelete && (
  <td className="px-2">
    <button
      onClick={(e) => { e.stopPropagation(); onDelete({ id: row.id, name: row.name }) }}
      title="Delete vendor" className="text-slate-500 hover:text-red-400 text-sm"
    >🗑</button>
  </td>
)}
```

- [ ] **Step 2: Wire into Vendors page**

Edit `frontend/src/pages/Vendors.tsx` — replace its body with:

```tsx
import { useEffect, useState } from 'react'
import { useAuth } from '../context/AuthContext'
import { getSupplyChainDashboard, SupplyChainDashboard } from '../api/supplyChain'
import { IncidentBanner } from '../components/vendors/IncidentBanner'
import { TierStatCards } from '../components/vendors/TierStatCards'
import { VendorTable } from '../components/vendors/VendorTable'
import { RiskMatrix } from '../components/vendors/RiskMatrix'
import { UnmappedDrawer } from '../components/vendors/UnmappedDrawer'
import { AddVendorModal } from '../components/vendors/AddVendorModal'
import { VendorDeleteDialog } from '../components/vendors/VendorDeleteDialog'

export function Vendors() {
  const { user } = useAuth()
  const [data, setData] = useState<SupplyChainDashboard | null>(null)
  const [drawerOpen, setDrawerOpen] = useState(false)
  const [addOpen, setAddOpen] = useState(false)
  const [deleteTarget, setDeleteTarget] = useState<{ id: number; name: string } | null>(null)
  const isAdmin = user?.role === 'admin'

  const refresh = () => getSupplyChainDashboard().then(setData)
  useEffect(() => { refresh() }, [])

  if (!data) return <div className="p-6 text-slate-400">Loading supply chain…</div>

  return (
    <div className="p-6 space-y-8">
      <header className="flex items-center justify-between">
        <h1 className="text-xl font-bold">Vendors / Supply Chain</h1>
        <div className="flex items-center gap-2">
          {isAdmin && (
            <button onClick={() => setAddOpen(true)}
                    className="bg-indigo-700 hover:bg-indigo-600 text-white text-sm px-3 py-1.5 rounded">
              + Add Vendor
            </button>
          )}
          <button onClick={() => setDrawerOpen(true)}
                  className="bg-slate-800 hover:bg-slate-700 text-slate-100 text-sm px-3 py-1.5 rounded">
            Unmapped ({data.tier_stats.unowned_libraries})
          </button>
        </div>
      </header>

      <section>
        <h2 className="uppercase text-xs text-slate-400 mb-2">Breach-First Triage</h2>
        {data.active_incident && <IncidentBanner banner={data.active_incident} />}
        <TierStatCards stats={data.tier_stats} />
        <VendorTable rows={data.vendors} onDelete={isAdmin ? setDeleteTarget : undefined} />
      </section>

      <section>
        <h2 className="uppercase text-xs text-slate-400 mb-2">Risk Matrix</h2>
        <RiskMatrix cells={data.matrix} />
      </section>

      <UnmappedDrawer open={drawerOpen} onClose={() => setDrawerOpen(false)} onMapped={refresh} />
      <AddVendorModal open={addOpen} onClose={() => setAddOpen(false)} onCreated={refresh} />
      {deleteTarget && (
        <VendorDeleteDialog vendor={deleteTarget}
                            onClose={() => setDeleteTarget(null)} onDeleted={refresh} />
      )}
    </div>
  )
}
```

- [ ] **Step 3: Run frontend tests**

```bash
cd frontend && npm test
```

Expected: existing + new tests pass.

- [ ] **Step 4: Smoke-build**

```bash
cd frontend && npm run build
```

Expected: build succeeds.

- [ ] **Step 5: Commit**

```bash
git add frontend/src/pages/Vendors.tsx frontend/src/components/vendors/VendorTable.tsx
git commit -m "frontend: wire Add Vendor + delete-trash into Vendors page"
```

---

## Phase 10 — Asset frontend

### Task 28: `ScanStatusPill` component

**Files:**
- Create: `frontend/src/components/assets/ScanStatusPill.tsx`

- [ ] **Step 1: Create the component**

Create `frontend/src/components/assets/ScanStatusPill.tsx`:

```tsx
import type { ScanJobStatus } from '../../api/assets'

const COLOR: Record<ScanJobStatus, string> = {
  pending: 'bg-slate-700 text-slate-300',
  running: 'bg-amber-900 text-amber-200',
  done:    'bg-emerald-900 text-emerald-200',
  failed:  'bg-red-900 text-red-200',
}

export function ScanStatusPill({ status }: { status: ScanJobStatus | null | undefined }) {
  if (!status) return <span className="text-xs text-slate-500">no scans</span>
  return (
    <span className={`px-1.5 py-0.5 rounded text-[10px] uppercase tracking-wide ${COLOR[status]}`}>
      {status}
    </span>
  )
}
```

- [ ] **Step 2: Commit**

```bash
git add frontend/src/components/assets/ScanStatusPill.tsx
git commit -m "frontend: ScanStatusPill"
```

---

### Task 29: `AddDomainModal` component (+ test)

**Files:**
- Create: `frontend/src/components/assets/AddDomainModal.tsx`
- Create: `frontend/src/components/assets/AddDomainModal.test.tsx`

- [ ] **Step 1: Write the failing test**

Create `frontend/src/components/assets/AddDomainModal.test.tsx`:

```typescript
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, it, expect, vi } from 'vitest'
import { AddDomainModal } from './AddDomainModal'

const createAsset = vi.fn()
vi.mock('../../api/assets', async () => {
  const actual: any = await vi.importActual('../../api/assets')
  return { ...actual, createAsset: (...args: any[]) => createAsset(...args) }
})

describe('AddDomainModal', () => {
  it('rejects URL without scheme', async () => {
    render(<AddDomainModal open onClose={() => {}} onCreated={() => {}} />)
    await userEvent.type(screen.getByLabelText(/name/i), 'auth-service')
    await userEvent.type(screen.getByLabelText(/url/i), 'auth.example.com')
    await userEvent.click(screen.getByRole('button', { name: /add domain/i }))
    expect(screen.getByText(/url must start with http/i)).toBeInTheDocument()
    expect(createAsset).not.toHaveBeenCalled()
  })

  it('submits with type=domain', async () => {
    createAsset.mockResolvedValueOnce({ id: 99 })
    const onCreated = vi.fn()
    render(<AddDomainModal open onClose={() => {}} onCreated={onCreated} />)
    await userEvent.type(screen.getByLabelText(/name/i), 'auth-service')
    await userEvent.type(screen.getByLabelText(/url/i), 'https://auth.example.com')
    await userEvent.click(screen.getByRole('button', { name: /add domain/i }))
    expect(createAsset).toHaveBeenCalledWith(expect.objectContaining({
      name: 'auth-service', url: 'https://auth.example.com', type: 'domain',
    }))
    expect(onCreated).toHaveBeenCalled()
  })
})
```

- [ ] **Step 2: Run tests to verify failure**

```bash
cd frontend && npm test -- AddDomainModal
```

Expected: 2 FAIL.

- [ ] **Step 3: Create the component**

Create `frontend/src/components/assets/AddDomainModal.tsx`:

```tsx
import { useState } from 'react'
import { createAsset } from '../../api/assets'

interface Props {
  open: boolean
  onClose: () => void
  onCreated: () => void
}

export function AddDomainModal({ open, onClose, onCreated }: Props) {
  const [name, setName] = useState('')
  const [url, setUrl] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)

  if (!open) return null

  async function submit() {
    setError(null)
    if (!/^https?:\/\//.test(url)) {
      setError('URL must start with http:// or https://')
      return
    }
    setSubmitting(true)
    try {
      await createAsset({ name, url, type: 'domain' })
      onCreated()
      onClose()
    } catch {
      setError('Failed to create domain.')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="fixed inset-0 z-40 flex items-center justify-center bg-black/60">
      <div className="bg-slate-950 border border-slate-800 rounded-lg p-5 w-[440px]">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-lg font-bold">Add Domain</h2>
          <button onClick={onClose} className="text-slate-400 hover:text-slate-200">✕</button>
        </div>

        <label className="block text-xs text-slate-400 mb-1" htmlFor="dn-name">Name</label>
        <input id="dn-name" className="w-full bg-slate-900 border border-slate-800 rounded px-2 py-1.5 mb-3 text-sm"
               value={name} onChange={e => setName(e.target.value)} />

        <label className="block text-xs text-slate-400 mb-1" htmlFor="dn-url">URL</label>
        <input id="dn-url" className="w-full bg-slate-900 border border-slate-800 rounded px-2 py-1.5 mb-3 text-sm font-mono"
               placeholder="https://auth.example.com" value={url} onChange={e => setUrl(e.target.value)} />

        {error && <p className="text-red-400 text-xs mb-2">{error}</p>}

        <div className="flex justify-end gap-2">
          <button onClick={onClose} className="text-slate-300 px-3 py-1.5 text-sm rounded">Cancel</button>
          <button onClick={submit} disabled={submitting || !name || !url}
                  className="bg-indigo-700 hover:bg-indigo-600 text-white px-3 py-1.5 text-sm rounded disabled:opacity-50">
            Add Domain
          </button>
        </div>
      </div>
    </div>
  )
}
```

- [ ] **Step 4: Run tests to verify pass**

```bash
cd frontend && npm test -- AddDomainModal
```

Expected: 2 PASS.

- [ ] **Step 5: Commit**

```bash
git add frontend/src/components/assets/AddDomainModal.tsx frontend/src/components/assets/AddDomainModal.test.tsx
git commit -m "frontend: AddDomainModal with URL scheme validation"
```

---

### Task 30: `AssetTable` component (+ test)

**Files:**
- Create: `frontend/src/components/assets/AssetTable.tsx`
- Create: `frontend/src/components/assets/AssetTable.test.tsx`

- [ ] **Step 1: Write the failing test**

Create `frontend/src/components/assets/AssetTable.test.tsx`:

```typescript
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, it, expect, vi } from 'vitest'
import { AssetTable } from './AssetTable'

const sampleAsset = {
  id: 1, name: 'auth-service', url: 'https://auth.example.com',
  ip_range: null, type: 'domain' as const, status: 'active' as const,
  scan_interval_hours: 24, last_scan_at: null, next_scan_at: null,
  created_at: '2026-04-25T00:00:00',
}

describe('AssetTable', () => {
  it('renders rows and triggers callbacks', async () => {
    const onScan = vi.fn(); const onDelete = vi.fn(); const onOpen = vi.fn()
    render(<AssetTable rows={[sampleAsset]} statuses={{ 1: 'done' }} detectionCounts={{ 1: 5 }}
                       onScan={onScan} onDelete={onDelete} onOpen={onOpen} />)
    expect(screen.getByText('auth-service')).toBeInTheDocument()
    expect(screen.getByText('5')).toBeInTheDocument()
    expect(screen.getByText('done')).toBeInTheDocument()

    await userEvent.click(screen.getByText('auth-service'))
    expect(onOpen).toHaveBeenCalledWith(1)

    await userEvent.click(screen.getByRole('button', { name: /scan/i }))
    expect(onScan).toHaveBeenCalledWith(1)

    await userEvent.click(screen.getByRole('button', { name: /delete/i }))
    expect(onDelete).toHaveBeenCalledWith(1)
  })
})
```

- [ ] **Step 2: Run tests to verify failure**

```bash
cd frontend && npm test -- AssetTable
```

Expected: FAIL.

- [ ] **Step 3: Create the component**

Create `frontend/src/components/assets/AssetTable.tsx`:

```tsx
import type { Asset, ScanJobStatus } from '../../api/assets'
import { ScanStatusPill } from './ScanStatusPill'

interface Props {
  rows: Asset[]
  statuses: Record<number, ScanJobStatus | undefined>
  detectionCounts: Record<number, number>
  onOpen: (id: number) => void
  onScan: (id: number) => void
  onDelete: (id: number) => void
}

export function AssetTable({ rows, statuses, detectionCounts, onOpen, onScan, onDelete }: Props) {
  if (rows.length === 0) {
    return <p className="text-slate-500 text-sm">No domains yet.</p>
  }
  return (
    <table className="w-full text-sm">
      <thead className="text-left text-xs uppercase text-slate-500">
        <tr>
          <th className="py-2">Domain</th>
          <th>Type</th>
          <th>Status</th>
          <th>Detections</th>
          <th></th>
        </tr>
      </thead>
      <tbody>
        {rows.map(r => (
          <tr key={r.id} className="border-t border-slate-800 hover:bg-slate-900/40">
            <td className="py-2 cursor-pointer" onClick={() => onOpen(r.id)}>
              <div className="font-semibold text-slate-100">{r.name}</div>
              <div className="text-xs text-slate-500">{r.url ?? r.ip_range}</div>
            </td>
            <td className="text-slate-400">{r.type}</td>
            <td><ScanStatusPill status={statuses[r.id]} /></td>
            <td className="text-slate-300">{detectionCounts[r.id] ?? 0}</td>
            <td className="text-right">
              <button onClick={(e) => { e.stopPropagation(); onScan(r.id) }}
                      className="text-xs text-indigo-400 hover:text-indigo-200 mr-3">Scan</button>
              <button onClick={(e) => { e.stopPropagation(); onDelete(r.id) }}
                      className="text-xs text-slate-500 hover:text-red-400">Delete</button>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}
```

- [ ] **Step 4: Run tests to verify pass**

```bash
cd frontend && npm test -- AssetTable
```

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add frontend/src/components/assets/AssetTable.tsx frontend/src/components/assets/AssetTable.test.tsx
git commit -m "frontend: AssetTable component"
```

---

### Task 31: `AssetDetailDrawer` component (+ test)

**Files:**
- Create: `frontend/src/components/assets/AssetDetailDrawer.tsx`
- Create: `frontend/src/components/assets/AssetDetailDrawer.test.tsx`

- [ ] **Step 1: Write the failing test**

Create `frontend/src/components/assets/AssetDetailDrawer.test.tsx`:

```typescript
import { render, screen, waitFor } from '@testing-library/react'
import { describe, it, expect, vi } from 'vitest'
import { AssetDetailDrawer } from './AssetDetailDrawer'

const listDetections = vi.fn()
const listScanJobs = vi.fn()
vi.mock('../../api/assets', () => ({
  listDetections: (...a: any[]) => listDetections(...a),
  listScanJobs: (...a: any[]) => listScanJobs(...a),
}))

describe('AssetDetailDrawer', () => {
  it('renders detections grouped by vendor + scan history', async () => {
    listDetections.mockResolvedValueOnce([{
      vendor: { id: 1, slug: 'cf', name: 'Cloudflare', criticality: 'tier_1', breach_status: 'none', website: null, breach_disclosed_at: null, breach_notes: null },
      signals: [
        { type: 'header', value: 'cf-ray: 8a1f', first_seen_at: '2026-04-25T00:00:00', last_seen_at: '2026-04-25T00:00:00' },
        { type: 'tls_issuer', value: 'Cloudflare, Inc.', first_seen_at: '2026-04-25T00:00:00', last_seen_at: '2026-04-25T00:00:00' },
      ],
    }])
    listScanJobs.mockResolvedValueOnce([
      { id: 7, type: 'web_recon', status: 'done', started_at: '2026-04-25T00:00:00', completed_at: '2026-04-25T00:00:01' },
    ])

    render(<AssetDetailDrawer assetId={42} onClose={() => {}} />)
    await waitFor(() => expect(screen.getByText('Cloudflare')).toBeInTheDocument())
    expect(screen.getByText(/cf-ray/)).toBeInTheDocument()
    expect(screen.getByText(/Cloudflare, Inc\./)).toBeInTheDocument()
    expect(screen.getByText(/web_recon/)).toBeInTheDocument()
  })

  it('shows empty state when no detections', async () => {
    listDetections.mockResolvedValueOnce([])
    listScanJobs.mockResolvedValueOnce([])
    render(<AssetDetailDrawer assetId={1} onClose={() => {}} />)
    await waitFor(() =>
      expect(screen.getByText(/no detections yet/i)).toBeInTheDocument()
    )
  })
})
```

- [ ] **Step 2: Run tests to verify failure**

```bash
cd frontend && npm test -- AssetDetailDrawer
```

Expected: 2 FAIL.

- [ ] **Step 3: Create the component**

Create `frontend/src/components/assets/AssetDetailDrawer.tsx`:

```tsx
import { useEffect, useState } from 'react'
import { listDetections, listScanJobs, VendorDetectionsGroup, ScanJobOut } from '../../api/assets'

interface Props {
  assetId: number
  onClose: () => void
}

export function AssetDetailDrawer({ assetId, onClose }: Props) {
  const [groups, setGroups] = useState<VendorDetectionsGroup[] | null>(null)
  const [jobs, setJobs] = useState<ScanJobOut[] | null>(null)

  useEffect(() => {
    Promise.all([listDetections(assetId), listScanJobs(assetId)])
      .then(([g, j]) => { setGroups(g); setJobs(j.slice(0, 5)) })
  }, [assetId])

  return (
    <div className="fixed inset-0 z-40 flex">
      <div className="flex-1 bg-black/60" onClick={onClose} />
      <div className="w-[560px] bg-slate-950 border-l border-slate-800 p-5 overflow-y-auto">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-lg font-bold">Asset Detail</h2>
          <button onClick={onClose} className="text-slate-400 hover:text-slate-200">✕</button>
        </div>

        <h3 className="uppercase text-xs text-slate-400 mb-2">Detections</h3>
        {groups === null ? (
          <p className="text-slate-400 text-sm">Loading…</p>
        ) : groups.length === 0 ? (
          <p className="text-slate-400 text-sm">
            No detections yet — scan is pending or no fingerprints matched.
          </p>
        ) : (
          <ul className="space-y-3 mb-6">
            {groups.map(g => (
              <li key={g.vendor.id} className="bg-slate-900 rounded p-3 border border-slate-800">
                <div className="flex items-center gap-2 mb-2">
                  <span className="text-xs px-1.5 py-0.5 bg-slate-800 rounded uppercase tracking-wide">
                    {g.vendor.criticality.replace('_', ' ')}
                  </span>
                  <span className="font-semibold">{g.vendor.name}</span>
                  <span className="text-xs text-slate-500">/{g.vendor.slug}</span>
                </div>
                <ul className="text-xs space-y-1">
                  {g.signals.map((s, i) => (
                    <li key={i} className="text-slate-300">
                      <span className="text-slate-500 mr-1">{s.type} →</span>
                      <span className="font-mono">{s.value}</span>
                    </li>
                  ))}
                </ul>
              </li>
            ))}
          </ul>
        )}

        <h3 className="uppercase text-xs text-slate-400 mb-2">Recent Scans</h3>
        {jobs === null ? (
          <p className="text-slate-400 text-sm">Loading…</p>
        ) : jobs.length === 0 ? (
          <p className="text-slate-400 text-sm">No scan history.</p>
        ) : (
          <ul className="space-y-1 text-xs">
            {jobs.map(j => (
              <li key={j.id} className="flex justify-between">
                <span className="font-mono">{j.type}</span>
                <span className={
                  j.status === 'done'    ? 'text-emerald-300' :
                  j.status === 'failed'  ? 'text-red-300' :
                  j.status === 'running' ? 'text-amber-300' :
                                           'text-slate-400'
                }>{j.status}</span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  )
}
```

- [ ] **Step 4: Run tests to verify pass**

```bash
cd frontend && npm test -- AssetDetailDrawer
```

Expected: 2 PASS.

- [ ] **Step 5: Commit**

```bash
git add frontend/src/components/assets/AssetDetailDrawer.tsx frontend/src/components/assets/AssetDetailDrawer.test.tsx
git commit -m "frontend: AssetDetailDrawer with grouped detections + scan history"
```

---

### Task 32: Rewrite `Assets.tsx` to a real list page

**Files:**
- Modify: `frontend/src/pages/Assets.tsx`

- [ ] **Step 1: Replace the stub**

Replace `frontend/src/pages/Assets.tsx` with:

```tsx
import { useEffect, useRef, useState } from 'react'
import {
  listAssets, createAsset, scanAsset, deleteAsset, listScanJobs, listDetections,
  Asset, ScanJobStatus,
} from '../api/assets'
import { AssetTable } from '../components/assets/AssetTable'
import { AddDomainModal } from '../components/assets/AddDomainModal'
import { AssetDetailDrawer } from '../components/assets/AssetDetailDrawer'

export function Assets() {
  const [rows, setRows] = useState<Asset[]>([])
  const [statuses, setStatuses] = useState<Record<number, ScanJobStatus | undefined>>({})
  const [counts, setCounts] = useState<Record<number, number>>({})
  const [addOpen, setAddOpen] = useState(false)
  const [detailId, setDetailId] = useState<number | null>(null)
  const pollRef = useRef<ReturnType<typeof setInterval> | null>(null)

  async function refresh() {
    const page = await listAssets({ per_page: 50 })
    setRows(page.data)
    const newStatuses: Record<number, ScanJobStatus | undefined> = {}
    const newCounts: Record<number, number> = {}
    await Promise.all(page.data.map(async (a) => {
      const [jobs, dets] = await Promise.all([listScanJobs(a.id), listDetections(a.id)])
      newStatuses[a.id] = jobs[0]?.status
      newCounts[a.id] = dets.reduce((acc, g) => acc + g.signals.length, 0)
    }))
    setStatuses(newStatuses)
    setCounts(newCounts)
  }

  useEffect(() => { refresh() }, [])

  // Poll every 5s while any row is in pending/running.
  useEffect(() => {
    const anyActive = Object.values(statuses).some(s => s === 'pending' || s === 'running')
    if (anyActive && !pollRef.current) {
      pollRef.current = setInterval(refresh, 5000)
    } else if (!anyActive && pollRef.current) {
      clearInterval(pollRef.current); pollRef.current = null
    }
    return () => { if (pollRef.current) { clearInterval(pollRef.current); pollRef.current = null } }
  }, [statuses])

  async function onScan(id: number) { await scanAsset(id); await refresh() }
  async function onDelete(id: number) {
    if (!confirm('Soft-delete asset? Detections will be removed.')) return
    await deleteAsset(id); await refresh()
  }

  return (
    <div className="p-6 space-y-6">
      <header className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-bold text-slate-100">Assets</h1>
          <p className="text-slate-400 text-sm">External-facing domains and IP ranges</p>
        </div>
        <button onClick={() => setAddOpen(true)}
                className="bg-indigo-700 hover:bg-indigo-600 text-white text-sm px-3 py-1.5 rounded">
          + Add Domain
        </button>
      </header>

      <AssetTable rows={rows} statuses={statuses} detectionCounts={counts}
                  onOpen={setDetailId} onScan={onScan} onDelete={onDelete} />

      <AddDomainModal open={addOpen} onClose={() => setAddOpen(false)} onCreated={refresh} />
      {detailId !== null && (
        <AssetDetailDrawer assetId={detailId} onClose={() => setDetailId(null)} />
      )}
    </div>
  )
}
```

- [ ] **Step 2: Build + test**

```bash
cd frontend && npm run build && npm test
```

Expected: build succeeds; all tests still pass.

- [ ] **Step 3: Commit**

```bash
git add frontend/src/pages/Assets.tsx
git commit -m "frontend: rewrite Assets page — list + add + detail drawer + 5s polling"
```

---

## Phase 11 — Verification

### Task 33: Full backend test run

- [ ] **Step 1: Run unit tests**

```bash
docker compose exec backend pytest tests/ -v --ignore=tests/integration
```

Expected: all PASS.

- [ ] **Step 2: Run integration tests**

```bash
docker compose exec backend pytest tests/integration/ -v
```

Expected: all PASS (including new web_recon, scan endpoint, detections endpoint, vendor delete force).

- [ ] **Step 3: Note any flakes; investigate before continuing.**

---

### Task 34: Full frontend test run

- [ ] **Step 1: Run vitest**

```bash
cd frontend && npm test
```

Expected: all PASS.

- [ ] **Step 2: Build for production**

```bash
cd frontend && npm run build
```

Expected: success, no TypeScript errors.

---

### Task 35: Browser QA

Use the recipe from `docs/superpowers/HANDOFF-2026-04-25.md` (host-side vite + container backend with the `docker-compose.override.yml` localhost workaround).

- [ ] **Step 1: Bring up backend + run host-side vite**

```bash
PATH="/Applications/Docker.app/Contents/Resources/bin:$PATH" docker compose up -d backend celery-worker celery-beat
cd frontend && npm install && npm run dev
```

- [ ] **Step 2: Seed login session**

```bash
PATH="/Applications/Docker.app/Contents/Resources/bin:$PATH" docker compose exec \
  -e DATABASE_URL=mysql+asyncmy://ccc:ccc@mysql:3306/ccc \
  -e PYTHONPATH=/app \
  backend python scripts/seed_browser_qa.py
```

Then set `session=qabrowser0...0` cookie at `http://localhost:5173`.

- [ ] **Step 3: Manual QA checklist (`/vendors`)**

- [ ] "+ Add Vendor" appears (admin user).
- [ ] Modal: typing name auto-fills slug; editing slug stops auto-sync.
- [ ] Submit creates the vendor; it appears in the table.
- [ ] Trash icon appears on each row.
- [ ] Delete on a vendor with no libraries/detections succeeds with one click.
- [ ] Delete on a vendor with libraries shows the blast-radius dialog.
- [ ] "Delete anyway" force-deletes; orphaned libraries appear in Unmapped drawer.

- [ ] **Step 4: Manual QA checklist (`/assets`)**

- [ ] "+ Add Domain" appears.
- [ ] URL validation rejects `auth.example.com` (no scheme).
- [ ] Submitting `https://www.cloudflare.com/` creates the asset and triggers a scan.
- [ ] Status pill cycles `pending → running → done` (5s polling).
- [ ] Detection count > 0 after scan completes.
- [ ] Clicking the row opens the drawer with grouped detections + raw signal evidence.
- [ ] Recent Scans section lists the latest job.
- [ ] "Scan" button re-triggers a scan; `last_seen_at` on existing detections refreshes (no duplicates).
- [ ] "Delete" soft-deletes the asset; detections vanish.

- [ ] **Step 5: Commit**

If any UI tweaks are needed during QA:

```bash
git add <files>
git commit -m "fix(qa): <specific issue>"
```

Otherwise no commit needed.

---

### Task 36: Update CLAUDE.md notes

**Files:**
- Modify: `CLAUDE.md`

- [ ] **Step 1: Add a brief mention of the new pillar**

In the "Architecture" section of `CLAUDE.md`, after the "Scanning pipeline (Risk Knowledge Graph pillar)" subsection, append:

```markdown
### Web reconnaissance pillar

`workers/web_recon.run_web_recon` (queue: `recon`) fetches each domain asset, runs a side-channel TLS handshake, parses HTML with `BeautifulSoup` + `SoupStrainer(['script', 'link'])` for speed, and matches headers / TLS issuer / script-srcs / cookies / link-hrefs against `app/scanning/web_fingerprints.yaml`. Detections persist to the `vendor_detections` table (unique on `(asset_id, vendor_id, signal_type, signal_value)`); re-running upserts `last_seen_at`. Vendors not yet in the DB are auto-created at the YAML's `criticality` with a `breach_notes` marker. Triggered on asset create (when type=domain), on demand via `POST /assets/{id}/scan`, and weekly via beat (Mon 03:00 UTC).
```

- [ ] **Step 2: Commit**

```bash
git add CLAUDE.md
git commit -m "docs: CLAUDE.md note for web reconnaissance pillar"
```

---

## Spec Coverage Check

| Spec section / requirement | Implemented in |
|---|---|
| §1 Overview / scope | Tasks 1–32 |
| §2.1 vendor_detections table | Tasks 3, 4 |
| §2.2 FK behavior (CASCADE / SET NULL) | Tasks 3, 4, 8, 9 |
| §2.3 Migration | Task 4 |
| §3.1 Fingerprint catalog YAML | Task 10 |
| §3.1 Fingerprint loader | Task 11 |
| §3.2 step 1 (skip non-domain) | Task 17 |
| §3.2 step 2 (job state lifecycle) | Task 17 |
| §3.2 step 3 (httpx fetch) | Task 14, 17 |
| §3.2 step 4 (TLS side channel + asyncio.to_thread) | Task 15 |
| §3.2 step 5 (HTML parse with SoupStrainer) | Task 14 |
| §3.2 step 6 (RawObservation bag) | Tasks 12, 14 |
| §3.2 step 7 (matcher) | Task 12 |
| §3.2 step 8 (auto-create vendor) | Task 16 |
| §3.2 step 9 (detection upsert) | Task 16 |
| §3.2 step 10 (finalize) | Task 17 |
| §3.2 step 11 (error path) | Task 17 |
| §3.3 auto-created vendor visibility | Task 16 (breach_notes marker) |
| §4.1 POST /vendors | Task 7 |
| §4.1 DELETE /vendors (no force, force) | Tasks 8, 9 |
| §4.2 ScanJobType.web_recon + dispatch fix | Tasks 2, 18, 20 |
| §4.3 GET /assets/{id}/detections | Task 22 |
| §4.4 Auto-trigger on POST /assets (domain) | Task 21 |
| §5.1 workers/web_recon.py | Task 19 |
| §5.2 scan_dispatch.py | Task 18 |
| §5.3 recon queue + compose update | Task 19 |
| §5.4 Weekly beat schedule | Task 19 |
| §6.1 Vendor add/delete UI | Tasks 25, 26, 27 |
| §6.1 Auto-slug behavior | Task 25 |
| §6.2 Domain inventory UI | Tasks 28, 29, 30, 32 |
| §6.3 Asset detail drawer | Task 31 |
| §6.4 API client additions | Tasks 23, 24 |
| §6.5 No sidebar change | (no task — explicitly nothing to do) |
| §7.1 Backend unit tests | Tasks 5, 6, 7, 8, 9, 11, 12, 13, 14, 18 |
| §7.2 Backend integration tests | Tasks 3, 16, 17, 20, 21, 22 |
| §7.3 Frontend tests | Tasks 25, 26, 29, 30, 31 |
| §7.4 Manual / browser QA | Task 35 |
| §8.1 Alembic migration | Task 4 |
| §8.2 New files | All implementation tasks |
| §8.3 Modified files | All implementation tasks |
| §9 Out of scope | (deliberately not implemented) |
