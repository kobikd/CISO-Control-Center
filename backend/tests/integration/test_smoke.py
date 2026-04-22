import pytest


@pytest.mark.asyncio
async def test_mysql_fixture_spins_up(mysql_db):
    result = await mysql_db.execute(__import__("sqlalchemy").text("SELECT 1"))
    assert result.scalar() == 1


@pytest.mark.asyncio
async def test_redis_fixture_flushes(redis_client):
    await redis_client.set("k", "v")
    assert await redis_client.get("k") == "v"
