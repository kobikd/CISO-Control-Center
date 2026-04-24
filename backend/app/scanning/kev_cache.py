from __future__ import annotations
import re
import redis.asyncio as aioredis

_CPE_VENDOR_PRODUCT = re.compile(r"^cpe:2\.3:a:([^:]+):([^:]+):")
_KEY_VP = "kev:vp"           # set of "<vendor>/<product>" (lowercase)
_KEY_VENDORS = "kev:vendor"  # set of "<vendor>" (lowercase)


def _norm(s: str) -> str:
    return s.lower().replace(" ", "_")


async def refresh_from_feed(client: aioredis.Redis, feed: dict) -> None:
    """Replace KEV cache with the contents of `feed` (CISA JSON shape)."""
    pipe = client.pipeline()
    pipe.delete(_KEY_VP, _KEY_VENDORS)
    for v in feed.get("vulnerabilities", []):
        vendor = _norm(v.get("vendorProject", ""))
        product = _norm(v.get("product", ""))
        if vendor:
            pipe.sadd(_KEY_VENDORS, vendor)
        if vendor and product:
            pipe.sadd(_KEY_VP, f"{vendor}/{product}")
    await pipe.execute()


async def contains(client: aioredis.Redis, cpe: str | None, purl: str | None) -> bool:
    if cpe:
        m = _CPE_VENDOR_PRODUCT.match(cpe)
        if m:
            vp = f"{_norm(m.group(1))}/{_norm(m.group(2))}"
            if await client.sismember(_KEY_VP, vp):
                return True
            if await client.sismember(_KEY_VENDORS, _norm(m.group(1))):
                return True
    if purl:
        # Crude extraction: the namespace between `pkg:<eco>/` and `/` or `@`.
        m = re.match(r"^pkg:[^/]+/([^/@]+)", purl)
        if m:
            # Maven purls use reverse-DNS namespaces (e.g. org.apache.logging.log4j).
            # Split on . - / @ and check each token against the vendor index.
            for token in re.split(r"[.\-/@]", m.group(1)):
                if token and await client.sismember(_KEY_VENDORS, _norm(token)):
                    return True
    return False
