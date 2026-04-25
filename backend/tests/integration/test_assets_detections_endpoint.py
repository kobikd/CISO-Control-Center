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
    cf = Vendor(slug="cf-det", name="Cloudflare Det", criticality=VendorCriticality.tier_1)
    st = Vendor(slug="st-det", name="Stripe Det", criticality=VendorCriticality.tier_1)
    db.add_all([a, cf, st])
    await db.flush()
    now = datetime.utcnow()
    db.add_all([
        VendorDetection(asset_id=a.id, vendor_id=cf.id, signal_type=DetectionSignalType.header,
                        signal_value="server: cloudflare", first_seen_at=now, last_seen_at=now),
        VendorDetection(asset_id=a.id, vendor_id=cf.id, signal_type=DetectionSignalType.tls_issuer,
                        signal_value="Cloudflare, Inc.", first_seen_at=now, last_seen_at=now),
        VendorDetection(asset_id=a.id, vendor_id=st.id, signal_type=DetectionSignalType.script_src,
                        signal_value="https://js.stripe.com/v3", first_seen_at=now, last_seen_at=now),
    ])
    await db.commit()
    client.cookies.set("session", admin_token)

    r = await client.get(f"/api/v1/assets/{a.id}/detections")
    assert r.status_code == 200
    body = r.json()
    by_slug = {g["vendor"]["slug"]: g for g in body}
    assert set(by_slug) == {"cf-det", "st-det"}
    assert len(by_slug["cf-det"]["signals"]) == 2
    assert len(by_slug["st-det"]["signals"]) == 1


@pytest.mark.asyncio
async def test_get_detections_empty(client, admin_token, mysql_db):
    db = mysql_db
    a = Asset(name="y", url="https://y.local", type=AssetType.domain,
              status=AssetStatus.active, scan_interval_hours=24)
    db.add(a)
    await db.commit()
    client.cookies.set("session", admin_token)
    r = await client.get(f"/api/v1/assets/{a.id}/detections")
    assert r.status_code == 200
    assert r.json() == []


@pytest.mark.asyncio
async def test_get_detections_404(client, admin_token):
    client.cookies.set("session", admin_token)
    r = await client.get("/api/v1/assets/9999/detections")
    assert r.status_code == 404
