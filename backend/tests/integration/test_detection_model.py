import pytest
from datetime import datetime
from sqlalchemy import select
from app.models.detection import VendorDetection, DetectionSignalType
from app.models.vendor import Vendor, VendorCriticality
from app.models.asset import Asset, AssetType, AssetStatus


@pytest.mark.asyncio
async def test_vendor_detection_persists_with_unique_constraint(mysql_db):
    db = mysql_db
    asset = Asset(
        name="x", url="https://x.local", type=AssetType.domain,
        status=AssetStatus.active, scan_interval_hours=24,
    )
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
    asset = Asset(
        name="x2", url="https://x2.local", type=AssetType.domain,
        status=AssetStatus.active, scan_interval_hours=24,
    )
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
