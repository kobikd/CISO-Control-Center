import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_unauthenticated_request_returns_401(client: AsyncClient):
    response = await client.get("/api/v1/assets")
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_auth_me_returns_user(client: AsyncClient, admin_user, admin_token):
    response = await client.get(
        "/auth/me",
        cookies={"session": admin_token},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["email"] == "admin@test.com"
    assert data["role"] == "admin"


@pytest.mark.asyncio
async def test_auth_me_without_cookie_returns_401(client: AsyncClient):
    response = await client.get("/auth/me")
    assert response.status_code == 401
