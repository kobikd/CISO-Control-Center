import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_list_assets_empty(client: AsyncClient, admin_token):
    r = await client.get("/api/v1/assets", cookies={"session": admin_token})
    assert r.status_code == 200
    body = r.json()
    assert body["data"] == []
    assert body["total"] == 0


@pytest.mark.asyncio
async def test_create_asset(client: AsyncClient, admin_token):
    r = await client.post(
        "/api/v1/assets",
        json={"name": "Main Site", "url": "https://example.com", "type": "domain"},
        cookies={"session": admin_token},
    )
    assert r.status_code == 201
    body = r.json()
    assert body["name"] == "Main Site"
    assert body["status"] == "active"
    assert body["id"] is not None


@pytest.mark.asyncio
async def test_get_asset(client: AsyncClient, admin_token):
    create = await client.post(
        "/api/v1/assets",
        json={"name": "API Asset", "url": "https://api.example.com", "type": "domain"},
        cookies={"session": admin_token},
    )
    asset_id = create.json()["id"]
    r = await client.get(f"/api/v1/assets/{asset_id}", cookies={"session": admin_token})
    assert r.status_code == 200
    assert r.json()["id"] == asset_id


@pytest.mark.asyncio
async def test_soft_delete_asset(client: AsyncClient, admin_token):
    create = await client.post(
        "/api/v1/assets",
        json={"name": "To Delete", "url": "https://delete.example.com", "type": "domain"},
        cookies={"session": admin_token},
    )
    asset_id = create.json()["id"]
    r = await client.delete(f"/api/v1/assets/{asset_id}", cookies={"session": admin_token})
    assert r.status_code == 204
    # Soft deleted — should not appear in list
    list_r = await client.get("/api/v1/assets", cookies={"session": admin_token})
    ids = [a["id"] for a in list_r.json()["data"]]
    assert asset_id not in ids


def test_scan_job_type_includes_web_recon():
    from app.models.asset import ScanJobType
    assert ScanJobType.web_recon.value == "web_recon"
