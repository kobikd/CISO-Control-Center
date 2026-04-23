import pytest
from app.models.library import Library, Ecosystem, LicenseType
from app.models.asset import Asset, AssetType
from app.models.vendor import Vendor, VendorCriticality


@pytest.mark.asyncio
async def test_library_vendor_and_flags(mysql_db):
    v = Vendor(name="AWS", slug="aws", criticality=VendorCriticality.tier_1)
    a = Asset(name="api.example.com", type=AssetType.domain)
    mysql_db.add_all([v, a])
    await mysql_db.commit()
    await mysql_db.refresh(v)
    await mysql_db.refresh(a)

    lib = Library(
        asset_id=a.id,
        name="boto3",
        ecosystem=Ecosystem.pypi,
        current_version="1.34.0",
        license_type=LicenseType.apache_2_0,
        vendor_id=v.id,
        is_eol=False,
        is_actively_exploited=True,
    )
    mysql_db.add(lib)
    await mysql_db.commit()
    await mysql_db.refresh(lib)
    assert lib.vendor_id == v.id
    assert lib.license_type == LicenseType.apache_2_0
    assert lib.is_actively_exploited is True
    assert lib.depth == 0
    assert lib.parent_library_id is None


@pytest.mark.asyncio
async def test_library_parent_edge(mysql_db):
    a = Asset(name="api.example.com", type=AssetType.domain)
    mysql_db.add(a)
    await mysql_db.commit()
    await mysql_db.refresh(a)

    parent = Library(asset_id=a.id, name="fastapi", ecosystem=Ecosystem.pypi,
                     current_version="0.111.0", license_type=LicenseType.mit, depth=0)
    mysql_db.add(parent)
    await mysql_db.commit()
    await mysql_db.refresh(parent)

    child = Library(asset_id=a.id, name="starlette", ecosystem=Ecosystem.pypi,
                    current_version="0.37.2", license_type=LicenseType.bsd_3_clause,
                    parent_library_id=parent.id, depth=1)
    mysql_db.add(child)
    await mysql_db.commit()
    await mysql_db.refresh(child)
    assert child.parent_library_id == parent.id
    assert child.depth == 1
