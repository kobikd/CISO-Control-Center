from __future__ import annotations
import os
from functools import lru_cache

import yaml

_YAML_PATH = os.path.join(os.path.dirname(__file__), "library_metadata.yaml")

# (display_name, repository_url|None, homepage_url|None)
Entry = tuple[str, str | None, str | None]


@lru_cache(maxsize=1)
def load_metadata() -> dict[str, Entry]:
    with open(_YAML_PATH) as f:
        raw = yaml.safe_load(f) or []
    out: dict[str, Entry] = {}
    for item in raw:
        name = (item.get("name") or "").lower()
        if not name:
            continue
        out[name] = (
            item.get("display_name") or name,
            item.get("repository") or None,
            item.get("homepage") or None,
        )
    return out


def lookup(library_name: str) -> Entry:
    md = load_metadata()
    entry = md.get(library_name.lower())
    if entry is not None:
        return entry
    return (library_name, None, None)
