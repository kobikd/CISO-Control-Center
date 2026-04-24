import json
from pathlib import Path
import pytest
from sqlalchemy import select
from unittest.mock import patch

from app.models.asset import Asset, AssetType
from app.models.library import Library, LicenseType
from app.models.vendor import Vendor, VendorCriticality
from app.scanning.sbom_tool import parse_cyclonedx, SBOM
from workers.scans import run_sca_scan_async


FIXTURE = Path(__file__).parent.parent / "fixtures" / "syft_output.json"


@pytest.mark.asyncio
async def test_run_sca_scan_persists_libraries_and_edges(mysql_db, redis_client):
    # Seed AWS vendor + boto3 exact mapping.
    aws = Vendor(name="AWS", slug="aws", criticality=VendorCriticality.tier_1)
    mysql_db.add(aws)
    await mysql_db.commit()
    await mysql_db.refresh(aws)

    from app.models.vendor import VendorPackageMapping
    mysql_db.add(VendorPackageMapping(ecosystem="pypi", package_name="boto3", vendor_id=aws.id))
    await mysql_db.commit()

    asset = Asset(name="service-a", type=AssetType.domain)
    mysql_db.add(asset)
    await mysql_db.commit()
    await mysql_db.refresh(asset)

    sbom = parse_cyclonedx(json.loads(FIXTURE.read_text()))
    with patch("app.scanning.sbom_tool.generate", return_value=sbom):
        await run_sca_scan_async(mysql_db, redis_client, asset.id)

    libs = (await mysql_db.execute(select(Library).where(Library.asset_id == asset.id))).scalars().all()
    by_name = {l.name: l for l in libs}
    assert set(by_name) == {"fastapi", "starlette", "boto3"}

    # boto3 resolved to AWS via exact map.
    assert by_name["boto3"].vendor_id == aws.id
    # starlette is transitive of fastapi.
    assert by_name["starlette"].parent_library_id == by_name["fastapi"].id
    assert by_name["starlette"].depth == 1
    # license enum applied.
    assert by_name["fastapi"].license_type == LicenseType.mit
    assert by_name["boto3"].license_type == LicenseType.apache_2_0
