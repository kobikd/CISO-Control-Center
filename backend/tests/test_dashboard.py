import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_dashboard_summary(client: AsyncClient, admin_token):
    r = await client.get("/api/v1/dashboard/summary", cookies={"session": admin_token})
    assert r.status_code == 200
    body = r.json()
    assert "total_assets" in body
    assert "open_critical" in body
    assert "open_high" in body
    assert "open_medium" in body
    assert "open_low" in body


@pytest.mark.asyncio
async def test_recent_activity(client: AsyncClient, admin_token):
    r = await client.get("/api/v1/dashboard/recent-activity", cookies={"session": admin_token})
    assert r.status_code == 200
    assert "data" in r.json()
