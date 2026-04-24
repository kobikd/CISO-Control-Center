import pytest
from app.scanning.eol_cache import refresh_from_data, is_eol


SAMPLE = {
    ("pypi", "django"): [
        {"cycle": "3.2", "eol": True},
        {"cycle": "4.2", "eol": False},
    ],
    ("npm", "node"): [
        {"cycle": "16", "eol": True},
        {"cycle": "20", "eol": False},
    ],
}


@pytest.mark.asyncio
async def test_is_eol_by_major_version(redis_client):
    await refresh_from_data(redis_client, SAMPLE)
    assert await is_eol(redis_client, "pypi", "django", "3.2.10") is True
    assert await is_eol(redis_client, "pypi", "django", "4.2.1") is False


@pytest.mark.asyncio
async def test_is_eol_unknown_package_false(redis_client):
    await refresh_from_data(redis_client, SAMPLE)
    assert await is_eol(redis_client, "pypi", "notreal", "1.0.0") is False
