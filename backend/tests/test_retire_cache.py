import json
import pytest
import fakeredis.aioredis

from app.scanning.retire_cache import get_retire_db


@pytest.fixture
def fake_redis():
    return fakeredis.aioredis.FakeRedis(decode_responses=True)


@pytest.mark.asyncio
async def test_get_retire_db_uses_redis_when_present(fake_redis):
    payload = {"foo": {"extractors": {"uri": ["/foo-([0-9.]+).js"]}, "vulnerabilities": []}}
    await fake_redis.set("ccc:retire_js", json.dumps(payload))
    db = await get_retire_db(fake_redis)
    assert "foo" in db
    assert db["foo"]["extractors"]["uri"] == ["/foo-([0-9.]+).js"]


@pytest.mark.asyncio
async def test_get_retire_db_falls_back_to_vendored_snapshot(fake_redis):
    db = await get_retire_db(fake_redis)
    assert "jquery" in db
    assert "extractors" in db["jquery"]


@pytest.mark.asyncio
async def test_get_retire_db_falls_back_on_malformed_redis(fake_redis):
    await fake_redis.set("ccc:retire_js", "not-json")
    db = await get_retire_db(fake_redis)
    assert "jquery" in db  # fell back to vendored
