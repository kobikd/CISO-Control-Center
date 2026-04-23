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
