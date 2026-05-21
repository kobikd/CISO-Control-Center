from __future__ import annotations
import logging
import re
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import urlsplit

from packaging.version import InvalidVersion, Version
from sqlalchemy import select, delete
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.web_library import (
    WebLibrary, WebLibraryVulnerability, WebLibraryPageAppearance, Severity,
)
from app.scanning import library_metadata as library_metadata_mod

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


_SEV_RANK = {Severity.low: 1, Severity.medium: 2, Severity.high: 3, Severity.critical: 4}


def _max_severity(severities: list[str]) -> Severity | None:
    parsed = [Severity(s) for s in severities if s in _VALID_SEVERITIES]
    if not parsed:
        return None
    return max(parsed, key=lambda s: _SEV_RANK[s])


async def persist_web_libraries(
    db: AsyncSession,
    asset_id: int,
    matches_per_page: list[tuple[int, list[WebLibraryMatch]]],
    retire_db: dict,
) -> None:
    """Upsert web_libraries, refresh their vulns, and link page appearances.

    matches_per_page: list of (scan_page_result_id, [WebLibraryMatch, ...]).
    """
    now = datetime.utcnow()

    # Flatten + group matches by (library_name, version) for upsert.
    grouped: dict[tuple[str, str | None], list[tuple[int, WebLibraryMatch]]] = {}
    for page_id, matches in matches_per_page:
        for m in matches:
            key = (m.library_name, m.version)
            grouped.setdefault(key, []).append((page_id, m))

    for (name, version), pairs in grouped.items():
        first_pair = pairs[0]
        first_match = first_pair[1]
        display_name, repo, homepage = library_metadata_mod.lookup(name)

        # Upsert parent row
        existing = (await db.execute(
            select(WebLibrary).where(
                WebLibrary.asset_id == asset_id,
                WebLibrary.library_name == name,
                WebLibrary.version == version,
            )
        )).scalar_one_or_none()

        if existing is None:
            lib = WebLibrary(
                asset_id=asset_id,
                library_name=name,
                version=version,
                repository_url=repo,
                homepage_url=homepage,
                is_self_hosted=first_match.is_self_hosted,
                has_sri=first_match.has_sri,
                source_url=first_match.source_url[:1000],
                is_vulnerable=False,
                severity_max=None,
                first_seen_at=now,
                last_seen_at=now,
            )
            db.add(lib)
            await db.flush()
        else:
            existing.last_seen_at = now
            # Refresh posture flags on every scan — the world changes.
            existing.has_sri = first_match.has_sri
            existing.is_self_hosted = first_match.is_self_hosted
            existing.source_url = first_match.source_url[:1000]
            lib = existing

        # Refresh vulns: delete-then-insert
        await db.execute(
            delete(WebLibraryVulnerability).where(WebLibraryVulnerability.web_library_id == lib.id)
        )
        resolved = resolve_vulnerabilities(name, version, retire_db)
        for r in resolved:
            db.add(WebLibraryVulnerability(
                web_library_id=lib.id,
                identifier=r.identifier[:50],
                severity=Severity(r.severity),
                summary=r.summary,
                info_url=r.info_url,
            ))
        lib.is_vulnerable = len(resolved) > 0
        lib.severity_max = _max_severity([r.severity for r in resolved])

        # Upsert per-page appearances
        for page_id, _m in pairs:
            ap = (await db.execute(
                select(WebLibraryPageAppearance).where(
                    WebLibraryPageAppearance.web_library_id == lib.id,
                    WebLibraryPageAppearance.scan_page_result_id == page_id,
                )
            )).scalar_one_or_none()
            if ap is None:
                db.add(WebLibraryPageAppearance(
                    web_library_id=lib.id,
                    scan_page_result_id=page_id,
                    first_seen_at=now,
                    last_seen_at=now,
                ))
            else:
                ap.last_seen_at = now

    await db.commit()
