from __future__ import annotations
import logging
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from packaging.version import InvalidVersion, Version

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


@dataclass(frozen=True)
class ResolvedVuln:
    identifier: str
    severity: str           # "low" | "medium" | "high" | "critical"
    summary: str
    info_url: str | None


def _parse(v: str) -> Version | None:
    try:
        return Version(v)
    except (InvalidVersion, TypeError):
        return None


def _version_in_range(version: Version, entry: dict) -> bool:
    """Mirror Retire.js range semantics: atOrAbove inclusive, below exclusive, atOrBelow inclusive."""
    lo = entry.get("atOrAbove")
    below = entry.get("below")
    at_or_below = entry.get("atOrBelow")
    if lo is not None:
        lo_v = _parse(lo)
        if lo_v is None or version < lo_v:
            return False
    if below is not None:
        b_v = _parse(below)
        if b_v is None or version >= b_v:
            return False
    if at_or_below is not None:
        ab_v = _parse(at_or_below)
        if ab_v is None or version > ab_v:
            return False
    # An entry with no bounds matches anything (Retire.js sometimes uses this).
    return True


def _pick_identifier(entry: dict, idx: int) -> str:
    identifiers = entry.get("identifiers") or {}
    cves = identifiers.get("CVE") or []
    if cves:
        return cves[0]
    for key in ("issue", "bug", "PR", "summary"):
        val = identifiers.get(key)
        if isinstance(val, str) and val:
            return val[:50]
    return f"RETIRE-{idx}"


def _pick_summary(entry: dict) -> str:
    identifiers = entry.get("identifiers") or {}
    summary = identifiers.get("summary")
    if isinstance(summary, str) and summary:
        return summary[:500]
    return "(no summary)"


def _pick_info_url(entry: dict) -> str | None:
    info = entry.get("info") or []
    if info and isinstance(info[0], str):
        return info[0][:500]
    return None


_VALID_SEVERITIES = {"low", "medium", "high", "critical"}


def resolve_vulnerabilities(library_name: str, version: str | None, db: dict) -> list[ResolvedVuln]:
    if version is None:
        return []
    lib_entry = db.get(library_name) or db.get(library_name.lower())
    if not lib_entry:
        return []
    v = _parse(version)
    if v is None:
        log.warning("retire_js_unparseable_version lib=%s version=%s", library_name, version)
        return []
    out: list[ResolvedVuln] = []
    for idx, entry in enumerate(lib_entry.get("vulnerabilities") or []):
        if not _version_in_range(v, entry):
            continue
        severity = (entry.get("severity") or "medium").lower()
        if severity not in _VALID_SEVERITIES:
            severity = "medium"
        out.append(ResolvedVuln(
            identifier=_pick_identifier(entry, idx),
            severity=severity,
            summary=_pick_summary(entry),
            info_url=_pick_info_url(entry),
        ))
    return out
