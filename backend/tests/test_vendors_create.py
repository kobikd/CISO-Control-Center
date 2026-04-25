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
