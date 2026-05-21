from __future__ import annotations
import asyncio
import httpx
import redis.asyncio as aioredis

from workers.celery_app import celery_app
from app.config import get_settings
from app.scanning import kev_cache, eol_cache, retire_cache as retire_cache_mod

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EOL_URL = "https://endoflife.date/api/{name}.json"
RETIRE_JS_URL = "https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-master.json"


async def refresh_kev_feed_async(client: aioredis.Redis) -> None:
    async with httpx.AsyncClient(timeout=30) as http:
        resp = await http.get(KEV_URL)
        resp.raise_for_status()
        feed = resp.json()
    await kev_cache.refresh_from_feed(client, feed)


async def refresh_eol_data_async(
    client: aioredis.Redis,
    packages: list[tuple[str, str]],
) -> None:
    data: dict[tuple[str, str], list[dict]] = {}
    async with httpx.AsyncClient(timeout=30) as http:
        for ecosystem, name in packages:
            try:
                resp = await http.get(EOL_URL.format(name=name))
                resp.raise_for_status()
                data[(ecosystem, name)] = resp.json()
            except Exception:
                continue
    await eol_cache.refresh_from_data(client, data)


async def refresh_retire_js_db_async(client: aioredis.Redis) -> None:
    async with httpx.AsyncClient(timeout=30) as http:
        resp = await http.get(RETIRE_JS_URL)
        resp.raise_for_status()
        data = resp.json()
    await retire_cache_mod.store_retire_db(client, data)


def _redis_client() -> aioredis.Redis:
    return aioredis.from_url(get_settings().redis_url, decode_responses=True)


# EOL tracker limits requests; we fetch a curated set each run.
_EOL_WATCHLIST: list[tuple[str, str]] = [
    ("pypi", "python"),
    ("pypi", "django"),
    ("npm", "nodejs"),
    ("maven", "java"),
]


@celery_app.task(name="workers.enrichment.refresh_kev_feed")
def refresh_kev_feed():
    client = _redis_client()
    try:
        asyncio.run(refresh_kev_feed_async(client))
    finally:
        asyncio.run(client.aclose())


@celery_app.task(name="workers.enrichment.refresh_eol_data")
def refresh_eol_data():
    client = _redis_client()
    try:
        asyncio.run(refresh_eol_data_async(client, _EOL_WATCHLIST))
    finally:
        asyncio.run(client.aclose())


@celery_app.task(name="workers.enrichment.refresh_retire_js_db")
def refresh_retire_js_db():
    client = _redis_client()
    try:
        asyncio.run(refresh_retire_js_db_async(client))
    finally:
        asyncio.run(client.aclose())
