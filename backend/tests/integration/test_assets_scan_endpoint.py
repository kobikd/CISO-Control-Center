import pytest
from unittest.mock import patch
from app.models.asset import Asset, AssetType, AssetStatus


@pytest.mark.asyncio
async def test_post_scan_creates_job_and_dispatches(client, admin_token, mysql_db):
    db = mysql_db
    a = Asset(name="x", url="https://x.local", type=AssetType.domain,
              status=AssetStatus.active, scan_interval_hours=24)
    db.add(a)
    await db.commit()
    client.cookies.set("session", admin_token)

    with patch("app.api.v1.assets.dispatch_scan") as dispatch:
        r = await client.post(f"/api/v1/assets/{a.id}/scan")
    assert r.status_code == 202
    body = r.json()
    assert body["status"] == "pending" and "scan_job_id" in body
    dispatch.assert_called_once()


@pytest.mark.asyncio
async def test_post_scan_404_for_missing_asset(client, admin_token):
    client.cookies.set("session", admin_token)
    r = await client.post("/api/v1/assets/9999/scan")
    assert r.status_code == 404


@pytest.mark.asyncio
async def test_post_asset_domain_auto_triggers_scan(client, admin_token):
    client.cookies.set("session", admin_token)
    with patch("app.api.v1.assets.dispatch_scan") as dispatch:
        r = await client.post("/api/v1/assets", json={
            "name": "auto", "url": "https://auto.local", "type": "domain",
        })
    assert r.status_code == 201
    dispatch.assert_called_once()


@pytest.mark.asyncio
async def test_post_asset_non_domain_no_auto_scan(client, admin_token):
    client.cookies.set("session", admin_token)
    with patch("app.api.v1.assets.dispatch_scan") as dispatch:
        r = await client.post("/api/v1/assets", json={
            "name": "ip", "ip_range": "10.0.0.0/24", "type": "cidr",
        })
    assert r.status_code == 201
    dispatch.assert_not_called()
