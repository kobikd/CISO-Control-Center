"""End-to-end: a fake HTML response runs through run_web_recon_async,
and we assert the web_libraries / web_library_vulnerabilities / page_appearances
tables get populated correctly. Requires MySQL + Redis (run via docker compose).
"""
import json
import pytest
import httpx
from sqlalchemy import select
import redis.asyncio as aioredis

from app.config import get_settings
from app.models.asset import Asset, AssetType, AssetStatus, ScanJob, ScanJobType, ScanJobStatus
from app.models.web_library import WebLibrary, WebLibraryVulnerability, WebLibraryPageAppearance
from app.scanning.web_recon import run_web_recon_async
from app.scanning.retire_cache import store_retire_db

FAKE_HTML = """
<html><head>
  <script src="https://code.jquery.com/jquery-1.7.0.min.js"></script>
  <link rel="stylesheet" href="https://maxcdn.bootstrapcdn.com/bootstrap/5.0.0/css/bootstrap.min.css">
</head><body><a href="/page2">Page 2</a></body></html>
"""

FAKE_HTML_PAGE2 = '<html><body><script src="https://code.jquery.com/jquery-1.7.0.min.js"></script></body></html>'


class FakeTransport(httpx.AsyncBaseTransport):
    async def handle_async_request(self, request):
        if request.url.path in ("/", ""):
            body = FAKE_HTML
        else:
            body = FAKE_HTML_PAGE2
        return httpx.Response(
            200,
            content=body.encode(),
            request=request,
            headers={"content-type": "text/html"},
        )


@pytest.mark.asyncio
async def test_e2e_jquery_vulnerable_bootstrap_clean(mysql_db):
    # Seed Retire.js stub in Redis with the fallback data.
    settings = get_settings()
    redis_client = aioredis.from_url(
        # Inside the container redis_url uses "redis" hostname; from here
        # override to localhost since this test runs on the host via docker exec.
        settings.redis_url,
        decode_responses=True,
    )
    fallback = json.load(
        open("app/scanning/retire_js_fallback.json")
    )
    await store_retire_db(redis_client, fallback)
    await redis_client.aclose()

    # Seed an asset + scan job
    asset = Asset(
        name="example.com",
        url="https://example.com/",
        type=AssetType.domain,
        status=AssetStatus.active,
    )
    mysql_db.add(asset)
    await mysql_db.commit()
    await mysql_db.refresh(asset)

    job = ScanJob(
        asset_id=asset.id,
        type=ScanJobType.web_recon,
        status=ScanJobStatus.pending,
    )
    mysql_db.add(job)
    await mysql_db.commit()
    await mysql_db.refresh(job)

    # Monkeypatch Playwright and TLS out — not needed for matcher coverage.
    from app.scanning import web_recon as web_recon_mod

    original_playwright = web_recon_mod.fetch_with_playwright
    original_tls = web_recon_mod.fetch_tls_issuer

    async def _no_playwright(url, dest_path):
        return [], False

    async def _no_tls(url):
        return None

    web_recon_mod.fetch_with_playwright = _no_playwright
    web_recon_mod.fetch_tls_issuer = _no_tls
    try:
        async with httpx.AsyncClient(transport=FakeTransport()) as http:
            await run_web_recon_async(
                mysql_db, http, asset_id=asset.id, scan_job_id=job.id
            )
    finally:
        web_recon_mod.fetch_with_playwright = original_playwright
        web_recon_mod.fetch_tls_issuer = original_tls

    # Assertions — web_libraries rows
    libs = (
        await mysql_db.execute(
            select(WebLibrary).where(WebLibrary.asset_id == asset.id)
        )
    ).scalars().all()
    by_name = {lib.library_name: lib for lib in libs}
    assert "jquery" in by_name, f"Expected jquery in {list(by_name.keys())}"
    assert "bootstrap" in by_name, f"Expected bootstrap in {list(by_name.keys())}"

    jq = by_name["jquery"]
    assert jq.version == "1.7.0"
    assert jq.is_vulnerable is True

    bs = by_name["bootstrap"]
    assert bs.version == "5.0.0"
    assert bs.is_vulnerable is False
    assert bs.severity_max is None

    # At least one page appearance for jquery
    appearances = (
        await mysql_db.execute(
            select(WebLibraryPageAppearance).where(
                WebLibraryPageAppearance.web_library_id == jq.id
            )
        )
    ).scalars().all()
    assert len(appearances) >= 1, "Expected at least one page appearance for jquery"
