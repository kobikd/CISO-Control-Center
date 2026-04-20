import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_list_libraries_empty(client: AsyncClient, admin_token):
    r = await client.get("/api/v1/libraries", cookies={"session": admin_token})
    assert r.status_code == 200
    assert r.json()["data"] == []
