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
