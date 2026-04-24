from __future__ import annotations
import re
import redis.asyncio as aioredis

_KEY = "eol:{ecosystem}:{name}"


def _major(version: str) -> str:
    m = re.match(r"^(\d+)(?:\.(\d+))?", version or "")
    if not m:
        return ""
    return f"{m.group(1)}.{m.group(2)}" if m.group(2) else m.group(1)


async def refresh_from_data(
    client: aioredis.Redis,
    data: dict[tuple[str, str], list[dict]],
) -> None:
    """Replace cached EOL data. `data[(ecosystem, name)] = [{cycle, eol}, ...]`."""
    pipe = client.pipeline()
    for (eco, name), cycles in data.items():
        key = _KEY.format(ecosystem=eco, name=name)
        pipe.delete(key)
        for c in cycles:
            if c.get("eol") is True:
                pipe.sadd(key, c["cycle"])
    await pipe.execute()


async def is_eol(client: aioredis.Redis, ecosystem: str, name: str, version: str) -> bool:
    major = _major(version)
    if not major:
        return False
    key = _KEY.format(ecosystem=ecosystem, name=name)
    if await client.sismember(key, major):
        return True
    # Also try just the major number.
    if "." in major and await client.sismember(key, major.split(".")[0]):
        return True
    return False
