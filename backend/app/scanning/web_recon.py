from __future__ import annotations
import asyncio
import logging
import os
import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime
from urllib.parse import urlsplit, urljoin

import httpx
from bs4 import BeautifulSoup, SoupStrainer
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.detection import DetectionSignalType, VendorDetection
from app.models.vendor import Vendor, VendorCriticality
from app.models.asset import Asset, AssetType, ScanJob, ScanJobStatus, ScanPageResult
from app.scanning.fingerprint_loader import FingerprintEntry, CompiledSignal, load_default

import redis.asyncio as aioredis
from app.config import get_settings as _get_settings
from app.scanning.web_libraries import match_web_libraries, persist_web_libraries
from app.scanning.retire_cache import get_retire_db
SCREENSHOTS_DIR = _get_settings().screenshots_dir

log = logging.getLogger(__name__)

_STRAINER = SoupStrainer(["script", "link"])
_ANCHOR_STRAINER = SoupStrainer("a")


@dataclass(frozen=True)
class RawObservation:
    headers: list[tuple[str, str]] = field(default_factory=list)
    tls_issuer: str | None = None
    script_srcs: list[str] = field(default_factory=list)
    link_hrefs: list[str] = field(default_factory=list)
    cookie_names: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Detection:
    vendor_slug: str
    signal_type: DetectionSignalType
    signal_value: str


def _match_signal(obs: RawObservation, sig: CompiledSignal) -> str | None:
    if sig.type is DetectionSignalType.header:
        for name, value in obs.headers:
            if name.lower() == sig.name and sig.pattern.search(value):
                return f"{name.lower()}: {value}"
        return None
    if sig.type is DetectionSignalType.tls_issuer:
        if obs.tls_issuer and sig.pattern.search(obs.tls_issuer):
            return obs.tls_issuer
        return None
    if sig.type is DetectionSignalType.script_src:
        for src in obs.script_srcs:
            if sig.pattern.search(src):
                return src
        return None
    if sig.type is DetectionSignalType.link_href:
        for href in obs.link_hrefs:
            if sig.pattern.search(href):
                return href
        return None
    if sig.type is DetectionSignalType.cookie:
        for name in obs.cookie_names:
            if sig.pattern.search(name):
                return name
        return None
    return None


def _extract_cn(issuer_rdns) -> str | None:
    """Pull commonName from getpeercert()['issuer'] tuple-of-RDN-tuples; fall back to organizationName."""
    cn: str | None = None
    org: str | None = None
    for rdn in issuer_rdns or ():
        for k, v in rdn:
            if k == "commonName":
                cn = v
            elif k == "organizationName" and org is None:
                org = v
    return cn or org


def _make_redis() -> aioredis.Redis:
    return aioredis.from_url(_get_settings().redis_url, decode_responses=True)


def parse_html_assets(body: str) -> tuple[list[str], list[str], dict[str, bool]]:
    soup = BeautifulSoup(body, "lxml", parse_only=_STRAINER)
    scripts: list[str] = []
    links: list[str] = []
    sri: dict[str, bool] = {}
    for s in soup.find_all("script"):
        src = s.get("src")
        if not src:
            continue
        scripts.append(src)
        sri[src] = bool((s.get("integrity") or "").strip())
    for ln in soup.find_all("link"):
        href = ln.get("href")
        if not href:
            continue
        links.append(href)
        sri[href] = bool((ln.get("integrity") or "").strip())
    return scripts, links, sri


def extract_navigation_links(body: str, page_url: str) -> list[str]:
    """Return absolute URLs from <a href> tags in body."""
    soup = BeautifulSoup(body, "lxml", parse_only=_ANCHOR_STRAINER)
    result: list[str] = []
    for a in soup.find_all("a", href=True):
        href = a["href"].strip()
        if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
            continue
        result.append(urljoin(page_url, href))
    return result


def filter_crawlable_urls(links: list[str], base_url: str, max_pages: int = 5) -> list[str]:
    """Keep URLs on the same host or its subdomains, deduped, up to max_pages."""
    base = urlsplit(base_url)
    base_host = (base.hostname or "").lower().removeprefix("www.")

    seen: set[str] = {base_url}
    result: list[str] = []
    for link in links:
        parts = urlsplit(link)
        if parts.scheme not in ("http", "https"):
            continue
        host = (parts.hostname or "").lower().removeprefix("www.")
        if host != base_host and not host.endswith("." + base_host):
            continue
        normalized = f"{parts.scheme}://{parts.netloc}{parts.path or '/'}"
        if normalized not in seen:
            seen.add(normalized)
            result.append(normalized)
            if len(result) >= max_pages:
                break
    return result


_SUBDOMAIN_WORDLIST = [
    "www", "mail", "remote", "blog", "webmail", "server", "ns1", "ns2",
    "smtp", "secure", "vpn", "m", "shop", "ftp", "mail2", "test", "portal",
    "ns", "ww1", "host", "support", "dev", "web", "bbs", "wap", "admin",
    "forum", "news", "app", "api", "staging", "prod", "beta", "old", "new",
    "mobile", "static", "cdn", "media", "images", "img", "docs", "help",
    "kb", "status", "monitor", "login", "auth", "sso", "id", "account",
    "accounts", "my", "git", "gitlab", "github", "jira", "confluence",
    "wiki", "intranet", "internal", "corp", "office", "vpn2", "remote2",
    "citrix", "rdp", "owa", "autodiscover", "mx", "smtp2", "pop", "imap",
]


async def _resolve(hostname: str) -> bool:
    """Return True if hostname resolves via DNS."""
    try:
        await asyncio.to_thread(socket.getaddrinfo, hostname, None)
        return True
    except OSError:
        return False


async def _brute_force_subdomains(base_domain: str) -> list[str]:
    """Try common subdomain prefixes via DNS and return those that resolve."""
    candidates = [f"{prefix}.{base_domain}" for prefix in _SUBDOMAIN_WORDLIST]
    results = await asyncio.gather(*[_resolve(c) for c in candidates])
    return [f"https://{c}" for c, ok in zip(candidates, results) if ok]


async def _probes_http(http: httpx.AsyncClient, url: str) -> bool:
    """Return True if the host actually responds to an HTTP request (any status is fine)."""
    try:
        await http.head(url, follow_redirects=True, timeout=5.0)
        return True
    except Exception:
        return False


async def discover_all_subdomains(http: httpx.AsyncClient, base_url: str) -> list[str]:
    """Discover subdomains via CT logs + DNS wordlist; HTTP-probe each before returning."""
    hostname = (urlsplit(base_url).hostname or "").lower().removeprefix("www.")
    if not hostname:
        return []
    ct, dns = await asyncio.gather(
        fetch_ct_subdomains(http, base_url),
        _brute_force_subdomains(hostname),
    )
    seen: set[str] = set()
    candidates: list[str] = []
    for url in ct + dns:
        if url not in seen:
            seen.add(url)
            candidates.append(url)

    probes = await asyncio.gather(*[_probes_http(http, u) for u in candidates])
    reachable = [u for u, ok in zip(candidates, probes) if ok]
    log.info("subdomain_discovery domain=%s ct=%d dns=%d candidates=%d reachable=%d",
             hostname, len(ct), len(dns), len(candidates), len(reachable))
    return reachable


async def fetch_ct_subdomains(http: httpx.AsyncClient, base_url: str) -> list[str]:
    """Query crt.sh Certificate Transparency logs and return verified https:// subdomain URLs."""
    hostname = (urlsplit(base_url).hostname or "").lower().removeprefix("www.")
    if not hostname:
        return []

    # Build URL with a raw request to avoid httpx percent-encoding the % wildcard
    crt_url = httpx.URL(f"https://crt.sh/").copy_with(raw_path=f"/?q=%.{hostname}&output=json".encode())
    try:
        resp = await http.get(crt_url, headers={"Accept": "application/json"}, timeout=30.0)
        if resp.status_code != 200:
            log.warning("ct_lookup_failed domain=%s status=%s", hostname, resp.status_code)
            return []
        data = resp.json()
    except Exception as exc:
        log.warning("ct_lookup_failed domain=%s err=%s", hostname, exc)
        return []

    seen: set[str] = set()
    candidates: list[str] = []
    for entry in data:
        for name in entry.get("name_value", "").split("\n"):
            name = name.strip().lower()
            if not name or name.startswith("*") or name == hostname:
                continue
            if not name.endswith("." + hostname):
                continue
            if name in seen:
                continue
            seen.add(name)
            candidates.append(name)

    log.info("ct_lookup domain=%s raw_candidates=%d", hostname, len(candidates))
    verified: list[str] = []
    for name in candidates:
        if await _resolve(name):
            verified.append(f"https://{name}")
    log.info("ct_lookup domain=%s verified=%d", hostname, len(verified))
    return verified


def _screenshot_path(scan_job_id: int, index: int) -> str:
    dir_path = os.path.join(SCREENSHOTS_DIR, str(scan_job_id))
    os.makedirs(dir_path, exist_ok=True)
    return os.path.join(dir_path, f"{index:03d}.png")


async def fetch_with_playwright(url: str, dest_path: str) -> tuple[list[str], bool]:
    """Load url in headless Chromium, intercept script network requests, take screenshot.

    Returns (dynamic_script_urls, screenshot_saved). Uses networkidle so GTM-injected
    scripts (Taboola, pixels, etc.) are captured even though they are absent from
    the raw HTML the httpx fetch sees.
    """
    try:
        from playwright.async_api import async_playwright
    except ImportError:
        log.warning("playwright not installed — skipping dynamic fetch for %s", url)
        return [], False

    def _norm(url: str) -> str:
        # Keep only scheme+netloc+path; query params are unique per request and
        # are too long to store, while the patterns only ever match on the base path.
        p = urlsplit(url)
        return f"{p.scheme}://{p.netloc}{p.path}"

    script_urls: list[str] = []
    try:
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(args=[
                "--no-sandbox", "--disable-setuid-sandbox", "--disable-dev-shm-usage",
            ])
            ctx = await browser.new_context(viewport={"width": 1280, "height": 800})
            page = await ctx.new_page()
            page.on("request", lambda r: script_urls.append(_norm(r.url)) if r.resource_type == "script" else None)
            await page.goto(url, wait_until="networkidle", timeout=20000)
            await page.screenshot(path=dest_path, full_page=False)
            await browser.close()
        log.info("playwright_fetch url=%s dynamic_scripts=%d screenshot=%s", url, len(script_urls), dest_path)
        return script_urls, True
    except Exception as exc:
        log.warning("playwright_fetch_failed url=%s err=%s", url, exc)
        return script_urls, os.path.exists(dest_path)


def _merge_dynamic_scripts(obs: RawObservation, dynamic_scripts: list[str]) -> RawObservation:
    if not dynamic_scripts:
        return obs
    merged = list({*obs.script_srcs, *dynamic_scripts})
    return RawObservation(
        headers=obs.headers,
        tls_issuer=obs.tls_issuer,
        script_srcs=merged,
        link_hrefs=obs.link_hrefs,
        cookie_names=obs.cookie_names,
    )


async def _persist_page_result(
    db: AsyncSession,
    scan_job_id: int,
    url: str,
    http_status: int | None,
    detections_count: int,
    screenshot_path: str | None,
    error: str | None,
) -> int:
    page = ScanPageResult(
        scan_job_id=scan_job_id,
        url=url,
        http_status=http_status,
        detections_count=detections_count,
        screenshot_path=screenshot_path,
        error=error,
        scanned_at=datetime.utcnow(),
    )
    db.add(page)
    await db.commit()
    await db.refresh(page)
    return page.id


def _cookie_names_from_headers(headers: httpx.Headers) -> list[str]:
    names: list[str] = []
    for raw in headers.get_list("set-cookie"):
        head = raw.split(";", 1)[0]
        name, _, _ = head.partition("=")
        name = name.strip()
        if name:
            names.append(name)
    return names


def build_observation_from_response(
    resp: httpx.Response,
    tls_issuer: str | None,
) -> tuple[RawObservation, dict[str, bool]]:
    headers: list[tuple[str, str]] = list(resp.headers.multi_items())
    body = resp.text or ""
    scripts, links, sri = parse_html_assets(body) if body else ([], [], {})
    cookies = _cookie_names_from_headers(resp.headers)
    obs = RawObservation(
        headers=headers,
        tls_issuer=tls_issuer,
        script_srcs=scripts,
        link_hrefs=links,
        cookie_names=cookies,
    )
    return obs, sri


def _fetch_tls_issuer_blocking(host: str, port: int = 443, timeout: float = 5.0) -> str | None:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
        return _extract_cn(cert.get("issuer", ()))
    except (OSError, ssl.SSLError) as exc:
        log.warning("tls_handshake_failed host=%s err=%s", host, exc)
        return None


async def fetch_tls_issuer(url: str) -> str | None:
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        return None
    host = parts.hostname
    port = parts.port or 443
    return await asyncio.to_thread(_fetch_tls_issuer_blocking, host, port)


def match_fingerprints(
    obs: RawObservation, fingerprints: list[FingerprintEntry],
) -> list[Detection]:
    """Run every fingerprint against the observation; first match per (vendor, signal_type) wins."""
    detections: list[Detection] = []
    for fp in fingerprints:
        seen_types: set[DetectionSignalType] = set()
        for sig in fp.signals:
            if sig.type in seen_types:
                continue
            value = _match_signal(obs, sig)
            if value is not None:
                detections.append(Detection(
                    vendor_slug=fp.vendor_slug,
                    signal_type=sig.type,
                    signal_value=value,
                ))
                seen_types.add(sig.type)
    return detections


# ── persistence ──────────────────────────────────────────────────────────────

async def _ensure_vendor(
    db: AsyncSession, slug: str, name: str, criticality: str,
) -> int:
    existing = (await db.execute(select(Vendor).where(Vendor.slug == slug))).scalar_one_or_none()
    if existing:
        return existing.id
    today = datetime.utcnow().date().isoformat()
    v = Vendor(
        slug=slug, name=name,
        criticality=VendorCriticality(criticality),
        breach_notes=f"auto-created by web recon on {today}",
    )
    db.add(v)
    await db.flush()
    return v.id


async def persist_detections(
    db: AsyncSession,
    asset_id: int,
    detections: list[Detection],
    slug_to_meta: dict[str, tuple[str, str]],
) -> None:
    now = datetime.utcnow()
    for d in detections:
        meta = slug_to_meta.get(d.vendor_slug)
        if not meta:
            continue
        vendor_id = await _ensure_vendor(db, d.vendor_slug, meta[0], meta[1])
        signal_value = d.signal_value[:500]

        existing = (await db.execute(
            select(VendorDetection).where(
                VendorDetection.asset_id == asset_id,
                VendorDetection.vendor_id == vendor_id,
                VendorDetection.signal_type == d.signal_type,
                VendorDetection.signal_value == signal_value,
            )
        )).scalar_one_or_none()
        if existing:
            await db.execute(
                update(VendorDetection)
                .where(VendorDetection.id == existing.id)
                .values(last_seen_at=now)
            )
        else:
            db.add(VendorDetection(
                asset_id=asset_id, vendor_id=vendor_id,
                signal_type=d.signal_type, signal_value=signal_value,
                first_seen_at=now, last_seen_at=now,
            ))
    await db.commit()


# ── orchestrator ─────────────────────────────────────────────────────────────

_FINGERPRINTS: list[FingerprintEntry] = []


def _fingerprints() -> list[FingerprintEntry]:
    global _FINGERPRINTS
    if not _FINGERPRINTS:
        _FINGERPRINTS = load_default()
    return _FINGERPRINTS


def _slug_meta(fps: list[FingerprintEntry]) -> dict[str, tuple[str, str]]:
    return {fp.vendor_slug: (fp.vendor_name, fp.criticality) for fp in fps}


async def run_web_recon_async(
    db: AsyncSession,
    http: httpx.AsyncClient,
    asset_id: int,
    scan_job_id: int,
) -> None:
    asset = await db.get(Asset, asset_id)
    job = await db.get(ScanJob, scan_job_id)
    if asset is None or job is None:
        raise ValueError(f"asset/job not found asset_id={asset_id} scan_job_id={scan_job_id}")

    if asset.type != AssetType.domain:
        job.status = ScanJobStatus.done
        job.error_message = "skipped: non-domain asset"
        job.completed_at = datetime.utcnow()
        await db.commit()
        return

    job.status = ScanJobStatus.running
    job.started_at = job.started_at or datetime.utcnow()
    await db.commit()

    try:
        url = asset.url or ""
        if not url:
            raise ValueError("asset.url is empty")

        ua = {"User-Agent": "CCC-Recon/0.1"}
        fps = _fingerprints()
        all_detections: list[Detection] = []
        web_lib_matches_per_page: list[tuple[int, list]] = []

        redis_client = _make_redis()
        try:
            retire_db = await get_retire_db(redis_client)
            asset_host = (urlsplit(url).hostname or "").lower().removeprefix("www.")

            # ── main page ─────────────────────────────────────────────────────────
            resp = await http.get(url, follow_redirects=True, timeout=10.0, headers=ua)
            tls_issuer = await fetch_tls_issuer(url)
            obs_static, sri = build_observation_from_response(resp, tls_issuer)

            shot_path = _screenshot_path(scan_job_id, 0)
            dynamic_scripts, shot_ok = await fetch_with_playwright(str(resp.url), shot_path)
            obs = _merge_dynamic_scripts(obs_static, dynamic_scripts)
            main_dets = match_fingerprints(obs, fps)
            all_detections.extend(main_dets)

            page_id = await _persist_page_result(
                db, scan_job_id, str(resp.url),
                resp.status_code, len(main_dets),
                shot_path if shot_ok else None, None,
            )
            web_lib_matches_per_page.append(
                (page_id, match_web_libraries(obs, asset_host, sri, retire_db))
            )
            log.info("scanned main_page url=%s status=%s detections=%d dynamic_scripts=%d",
                     resp.url, resp.status_code, len(main_dets), len(dynamic_scripts))

            # ── subpages / subdomains ─────────────────────────────────────────────
            extra_urls = filter_crawlable_urls(
                extract_navigation_links(resp.text or "", str(resp.url)),
                url, max_pages=5,
            )
            tls_cache: dict[str, str | None] = {urlsplit(url).hostname or "": tls_issuer}

            for idx, extra_url in enumerate(extra_urls, 1):
                try:
                    extra_resp = await http.get(extra_url, follow_redirects=True, timeout=10.0, headers=ua)
                    extra_host = urlsplit(extra_url).hostname or ""
                    if extra_host not in tls_cache:
                        tls_cache[extra_host] = await fetch_tls_issuer(extra_url)
                    extra_obs_static, extra_sri = build_observation_from_response(extra_resp, tls_cache[extra_host])

                    shot_path = _screenshot_path(scan_job_id, idx)
                    dyn_scripts, shot_ok = await fetch_with_playwright(str(extra_resp.url), shot_path)
                    extra_obs = _merge_dynamic_scripts(extra_obs_static, dyn_scripts)
                    page_dets = match_fingerprints(extra_obs, fps)
                    all_detections.extend(page_dets)

                    page_id = await _persist_page_result(
                        db, scan_job_id, str(extra_resp.url),
                        extra_resp.status_code, len(page_dets),
                        shot_path if shot_ok else None, None,
                    )
                    web_lib_matches_per_page.append(
                        (page_id, match_web_libraries(extra_obs, asset_host, extra_sri, retire_db))
                    )
                    log.info("crawled_page url=%s status=%s detections=%d dynamic_scripts=%d",
                             extra_url, extra_resp.status_code, len(page_dets), len(dyn_scripts))
                except Exception as exc:
                    log.warning("subpage_fetch_failed url=%s err=%s", extra_url, exc)
                    await _persist_page_result(db, scan_job_id, extra_url, None, 0, None, str(exc))

            # ── deduplicate by (vendor, signal_type, signal_value) ───────────────
            seen: set[tuple[str, DetectionSignalType, str]] = set()
            unique_detections = [
                d for d in all_detections
                if not (key := (d.vendor_slug, d.signal_type, d.signal_value)) in seen
                and not seen.add(key)  # type: ignore[func-returns-value]
            ]

            await persist_detections(db, asset_id=asset_id, detections=unique_detections,
                                     slug_to_meta=_slug_meta(fps))

            await persist_web_libraries(db, asset_id, web_lib_matches_per_page, retire_db)
        finally:
            await redis_client.aclose()

        asset.last_scan_at = datetime.utcnow()
        job.status = ScanJobStatus.done
        job.completed_at = datetime.utcnow()
        await db.commit()
    except Exception as exc:
        job.status = ScanJobStatus.failed
        job.error_message = f"{type(exc).__name__}: {exc}"
        job.completed_at = datetime.utcnow()
        await db.commit()
        raise
