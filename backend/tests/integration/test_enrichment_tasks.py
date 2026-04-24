import pytest
from unittest.mock import AsyncMock, patch
from workers.enrichment import refresh_kev_feed_async, refresh_eol_data_async


@pytest.mark.asyncio
async def test_refresh_kev_feed_fetches_and_caches(redis_client, monkeypatch):
    fake_feed = {"vulnerabilities": [
        {"cveID": "CVE-1", "vendorProject": "Okta", "product": "X"}
    ]}

    async def fake_get(self, url):
        class R:
            def raise_for_status(self): ...
            def json(self_): return fake_feed
        return R()

    import httpx
    monkeypatch.setattr(httpx.AsyncClient, "get", fake_get)

    await refresh_kev_feed_async(redis_client)
    from app.scanning.kev_cache import contains
    assert await contains(redis_client, cpe="cpe:2.3:a:okta:x:1:*:*:*:*:*:*:*", purl=None)


@pytest.mark.asyncio
async def test_refresh_eol_data_caches(redis_client, monkeypatch):
    async def fake_get(self, url):
        class R:
            def raise_for_status(self): ...
            def json(self_):
                return [{"cycle": "3.10", "eol": True}]
        return R()
    import httpx
    monkeypatch.setattr(httpx.AsyncClient, "get", fake_get)

    await refresh_eol_data_async(redis_client, [("pypi", "python")])
    from app.scanning.eol_cache import is_eol
    assert await is_eol(redis_client, "pypi", "python", "3.10.7") is True
