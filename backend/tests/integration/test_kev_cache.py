import json
import pytest
from app.scanning.kev_cache import refresh_from_feed, contains


SAMPLE_FEED = {
    "vulnerabilities": [
        {"cveID": "CVE-2026-1141", "vendorProject": "Okta", "product": "Access",
         "vulnerabilityName": "session leak"},
        {"cveID": "CVE-2025-0001", "vendorProject": "Apache", "product": "Log4j",
         "vulnerabilityName": "rce"},
    ]
}


@pytest.mark.asyncio
async def test_refresh_and_contains_by_cpe(redis_client):
    await refresh_from_feed(redis_client, SAMPLE_FEED)
    assert await contains(redis_client, cpe="cpe:2.3:a:okta:access:1.0:*:*:*:*:*:*:*", purl=None)
    assert not await contains(redis_client, cpe="cpe:2.3:a:stripe:checkout:1:*:*:*:*:*:*:*", purl=None)


@pytest.mark.asyncio
async def test_refresh_replaces_previous_feed(redis_client):
    await refresh_from_feed(redis_client, SAMPLE_FEED)
    await refresh_from_feed(redis_client, {"vulnerabilities": []})
    assert not await contains(redis_client, cpe="cpe:2.3:a:okta:access:1.0:*:*:*:*:*:*:*", purl=None)


@pytest.mark.asyncio
async def test_contains_by_purl_vendor_hit(redis_client):
    # Feed match on vendor alone — useful when CPE is absent.
    await refresh_from_feed(redis_client, SAMPLE_FEED)
    assert await contains(redis_client, cpe=None, purl="pkg:maven/org.apache.logging.log4j/log4j-core@2.14.0")
