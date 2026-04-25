from __future__ import annotations
from dataclasses import dataclass, field

from app.models.detection import DetectionSignalType
from app.scanning.fingerprint_loader import FingerprintEntry, CompiledSignal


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
