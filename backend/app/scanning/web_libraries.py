from __future__ import annotations
import logging
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class WebLibraryMatch:
    library_name: str
    version: str | None
    source_url: str
    has_sri: bool
    is_self_hosted: bool


def _host_matches(url: str, asset_host: str) -> bool:
    host = (urlsplit(url).hostname or "").lower().removeprefix("www.")
    base = (asset_host or "").lower().removeprefix("www.")
    if not host or not base:
        return False
    return host == base or host.endswith("." + base)


def _try_extractors(url: str, extractors: dict) -> str | None:
    for pattern in extractors.get("uri", []) or []:
        try:
            m = re.search(pattern, url)
        except re.error:
            continue
        if m and m.groups():
            return m.group(1)
    path_basename = urlsplit(url).path.rsplit("/", 1)[-1]
    for pattern in extractors.get("filename", []) or []:
        try:
            m = re.search(pattern, path_basename)
        except re.error:
            continue
        if m and m.groups():
            return m.group(1)
    return None


def match_web_libraries(
    obs,                         # app.scanning.web_recon.RawObservation
    asset_host: str,
    sri_map: dict[str, bool],
    db: dict,
) -> list[WebLibraryMatch]:
    candidates: list[str] = list(obs.script_srcs) + list(obs.link_hrefs)
    seen: set[tuple[str, str | None]] = set()
    out: list[WebLibraryMatch] = []
    for url in candidates:
        for lib_name, lib_entry in db.items():
            extractors = lib_entry.get("extractors") or {}
            version = _try_extractors(url, extractors)
            if version is None:
                # No version extracted: skip — V1 only records when we have a version
                # so the row is meaningful for vuln resolution.
                continue
            key = (lib_name.lower(), version)
            if key in seen:
                continue
            seen.add(key)
            out.append(WebLibraryMatch(
                library_name=lib_name.lower(),
                version=version,
                source_url=url,
                has_sri=bool(sri_map.get(url, False)),
                is_self_hosted=_host_matches(url, asset_host),
            ))
            break  # one library per URL
    return out
