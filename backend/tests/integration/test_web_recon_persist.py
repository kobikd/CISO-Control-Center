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
    a = Asset(name="x", url="https://x.local", type=AssetType.domain,
              status=AssetStatus.active, scan_interval_hours=24)
    db.add(a)
    await db.commit()
    detections = [Detection(
        vendor_slug="cf-new",
        signal_type=DetectionSignalType.header,
        signal_value="server: cloudflare-nginx",
    )]
    await persist_detections(
        db, asset_id=a.id, detections=detections,
        slug_to_meta={"cf-new": ("Cloudflare New", "tier_1")},
    )
    vendors = (await db.execute(select(Vendor))).scalars().all()
    assert any(v.slug == "cf-new" and v.criticality == VendorCriticality.tier_1 for v in vendors)
    rows = (await db.execute(select(VendorDetection))).scalars().all()
    assert len(rows) == 1


@pytest.mark.asyncio
async def test_persist_upserts_last_seen_at(mysql_db):
    db = mysql_db
    a = Asset(name="y", url="https://y.local", type=AssetType.domain,
              status=AssetStatus.active, scan_interval_hours=24)
    db.add(a)
    await db.commit()
    detections = [Detection(
        vendor_slug="cf-upsert",
        signal_type=DetectionSignalType.tls_issuer,
        signal_value="Cloudflare, Inc.",
    )]
    meta = {"cf-upsert": ("Cloudflare Upsert", "tier_2")}
    await persist_detections(db, asset_id=a.id, detections=detections, slug_to_meta=meta)
    rows1 = (await db.execute(select(VendorDetection))).scalars().all()
    assert len(rows1) == 1
    first_seen = rows1[0].first_seen_at

    # Second run — should not duplicate, should update last_seen_at
    await persist_detections(db, asset_id=a.id, detections=detections, slug_to_meta=meta)
    rows2 = (await db.execute(select(VendorDetection))).scalars().all()
    assert len(rows2) == 1
    assert rows2[0].first_seen_at == first_seen
