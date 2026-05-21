from __future__ import annotations
import json
import logging
import os
import redis.asyncio as aioredis

log = logging.getLogger(__name__)

_REDIS_KEY = "ccc:retire_js"
_FALLBACK_PATH = os.path.join(os.path.dirname(__file__), "retire_js_fallback.json")


def _load_fallback() -> dict:
    with open(_FALLBACK_PATH) as f:
        return json.load(f)


async def get_retire_db(client: aioredis.Redis) -> dict:
    """Return the Retire.js DB from Redis, falling back to the vendored snapshot."""
    try:
        raw = await client.get(_REDIS_KEY)
        if raw:
            return json.loads(raw)
    except (json.JSONDecodeError, ValueError) as exc:
        log.warning("retire_cache_malformed_redis err=%s", exc)
    except Exception as exc:
        log.warning("retire_cache_redis_err err=%s", exc)
    return _load_fallback()


async def store_retire_db(client: aioredis.Redis, data: dict, ttl_seconds: int = 48 * 3600) -> None:
    await client.set(_REDIS_KEY, json.dumps(data), ex=ttl_seconds)
