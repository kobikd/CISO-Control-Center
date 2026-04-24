import pytest
from sqlalchemy import select
from app.models.asset import Asset, AssetType
from app.models.library import Library, Ecosystem, LicenseType
from app.models.vendor import Vendor, VendorCriticality, VendorPackageMapping


@pytest.mark.asyncio
async def test_list_libraries_unmapped_filter(client, mysql_db, admin_token):
    a = Asset(name="a.example.com", type=AssetType.domain)
    mysql_db.add(a)
    await mysql_db.commit()
    await mysql_db.refresh(a)

    v = Vendor(name="AWS", slug="aws", criticality=VendorCriticality.tier_1)
    mysql_db.add(v)
    await mysql_db.commit()
    await mysql_db.refresh(v)

    mysql_db.add_all([
        Library(asset_id=a.id, name="boto3", ecosystem=Ecosystem.pypi,
                license_type=LicenseType.apache_2_0, vendor_id=v.id),
        Library(asset_id=a.id, name="weirdlib", ecosystem=Ecosystem.pypi,
                license_type=LicenseType.unknown, vendor_id=None),
    ])
    await mysql_db.commit()

    r = await client.get("/api/v1/libraries?unmapped=true",
                        cookies={"session": admin_token})
    assert r.status_code == 200
    names = [x["name"] for x in r.json()["data"]]
    assert names == ["weirdlib"]


@pytest.mark.asyncio
async def test_map_vendor_creates_mapping_and_updates_library(client, mysql_db, admin_token):
    a = Asset(name="a.example.com", type=AssetType.domain)
    v = Vendor(name="Okta", slug="okta", criticality=VendorCriticality.tier_1)
    mysql_db.add_all([a, v])
    await mysql_db.commit()
    await mysql_db.refresh(a)
    await mysql_db.refresh(v)

    lib = Library(asset_id=a.id, name="okta-helper", ecosystem=Ecosystem.pypi,
                  license_type=LicenseType.unknown, vendor_id=None)
    mysql_db.add(lib)
    await mysql_db.commit()
    await mysql_db.refresh(lib)

    r = await client.post(f"/api/v1/libraries/{lib.id}/map-vendor",
                          json={"vendor_id": v.id},
                          cookies={"session": admin_token})
    assert r.status_code == 200

    await mysql_db.refresh(lib)
    assert lib.vendor_id == v.id

    mapping = (await mysql_db.execute(
        select(VendorPackageMapping).where(
            VendorPackageMapping.ecosystem == "pypi",
            VendorPackageMapping.package_name == "okta-helper",
        )
    )).scalar_one()
    assert mapping.vendor_id == v.id
