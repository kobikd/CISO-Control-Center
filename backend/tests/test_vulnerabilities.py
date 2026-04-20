import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_list_vulnerabilities_empty(client: AsyncClient, admin_token):
    r = await client.get("/api/v1/vulnerabilities", cookies={"session": admin_token})
    assert r.status_code == 200
    assert r.json()["data"] == []


@pytest.mark.asyncio
async def test_patch_vulnerability_status(client: AsyncClient, admin_token, db):
    from app.models.asset import Asset, AssetType
    from app.models.vulnerability import Vulnerability, VulnSeverity, VulnStatus
    asset = Asset(name="Test", type=AssetType.domain)
    db.add(asset)
    await db.commit()
    await db.refresh(asset)
    vuln = Vulnerability(asset_id=asset.id, title="Test Vuln", severity=VulnSeverity.high)
    db.add(vuln)
    await db.commit()
    await db.refresh(vuln)
    r = await client.patch(
        f"/api/v1/vulnerabilities/{vuln.id}",
        json={"status": "fixed"},
        cookies={"session": admin_token},
    )
    assert r.status_code == 200
    assert r.json()["status"] == "fixed"
