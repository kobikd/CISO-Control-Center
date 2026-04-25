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
async def test_delete_vendor_with_libraries_returns_409(client, admin_token, db):
    v = Vendor(name="VendorR", slug="vendor-r", criticality=VendorCriticality.tier_3)
    db.add(v)
    await db.flush()
    a = Asset(name="a", url="https://a.local", type=AssetType.domain,
              status=AssetStatus.active, scan_interval_hours=24)
    db.add(a)
    await db.flush()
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
    v = Vendor(name="x-rq", slug="x-rq", criticality=VendorCriticality.tier_3)
    db.add(v)
    await db.commit()
    r = await client.delete(f"/api/v1/vendors/{v.id}")
    assert r.status_code == 401


@pytest.mark.asyncio
async def test_delete_missing_vendor_404(client, admin_token):
    client.cookies.set("session", admin_token)
    r = await client.delete("/api/v1/vendors/9999")
    assert r.status_code == 404


@pytest.mark.asyncio
async def test_delete_vendor_force_nullifies_libraries(client, admin_token, db):
    from sqlalchemy import select as _sel
    v = Vendor(name="V-force", slug="v-force", criticality=VendorCriticality.tier_3)
    db.add(v)
    await db.flush()
    a = Asset(name="a-f", url="https://a-f.local", type=AssetType.domain,
              status=AssetStatus.active, scan_interval_hours=24)
    db.add(a)
    await db.flush()
    lib = Library(
        asset_id=a.id, name="lib-f", ecosystem=Ecosystem.npm,
        current_version="1.0.0", license_type=LicenseType.mit, vendor_id=v.id,
    )
    db.add(lib)
    await db.commit()
    client.cookies.set("session", admin_token)
    r = await client.delete(f"/api/v1/vendors/{v.id}?force=true")
    assert r.status_code == 204
    refreshed = (await db.execute(_sel(Library).where(Library.id == lib.id))).scalar_one()
    assert refreshed.vendor_id is None
