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
