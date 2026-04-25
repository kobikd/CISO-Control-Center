from __future__ import annotations
import asyncio
import logging
import socket
import ssl
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpx
from bs4 import BeautifulSoup, SoupStrainer

from app.models.detection import DetectionSignalType
from app.scanning.fingerprint_loader import FingerprintEntry, CompiledSignal

log = logging.getLogger(__name__)

_STRAINER = SoupStrainer(["script", "link"])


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


def parse_html_assets(body: str) -> tuple[list[str], list[str]]:
    soup = BeautifulSoup(body, "lxml", parse_only=_STRAINER)
    scripts = [s.get("src") for s in soup.find_all("script") if s.get("src")]
    links = [ln.get("href") for ln in soup.find_all("link") if ln.get("href")]
    return scripts, links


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
) -> RawObservation:
    headers: list[tuple[str, str]] = list(resp.headers.multi_items())
    body = resp.text or ""
    scripts, links = parse_html_assets(body) if body else ([], [])
    cookies = _cookie_names_from_headers(resp.headers)
    return RawObservation(
        headers=headers,
        tls_issuer=tls_issuer,
        script_srcs=scripts,
        link_hrefs=links,
        cookie_names=cookies,
    )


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
