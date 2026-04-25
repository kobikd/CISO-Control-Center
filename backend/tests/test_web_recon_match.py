import re
from app.scanning.web_recon import RawObservation, match_fingerprints, Detection
from app.scanning.fingerprint_loader import FingerprintEntry, CompiledSignal
from app.models.detection import DetectionSignalType


def _fp(slug, *signals):
    return FingerprintEntry(
        vendor_slug=slug, vendor_name=slug.title(),
        criticality="tier_3", signals=tuple(signals),
    )


def _sig(t, pattern, name=None):
    return CompiledSignal(
        type=DetectionSignalType(t),
        name=name,
        pattern=re.compile(pattern, re.IGNORECASE),
    )


def test_match_header():
    obs = RawObservation(
        headers=[("server", "cloudflare-nginx"), ("x-other", "v")],
        tls_issuer=None, script_srcs=[], link_hrefs=[], cookie_names=[],
    )
    fps = [_fp("cf", _sig("header", r"^cloudflare", name="server"))]
    results = match_fingerprints(obs, fps)
    assert len(results) == 1
    assert results[0].vendor_slug == "cf"
    assert results[0].signal_type == DetectionSignalType.header
    assert "cloudflare-nginx" in results[0].signal_value


def test_match_collects_distinct_signal_types_per_vendor():
    obs = RawObservation(
        headers=[("server", "cloudflare"), ("cf-ray", "8a1f")],
        tls_issuer=None, script_srcs=[], link_hrefs=[], cookie_names=[],
    )
    fps = [_fp("cf",
        _sig("header", r"^cloudflare", name="server"),
        _sig("header", r".+", name="cf-ray"),
    )]
    out = match_fingerprints(obs, fps)
    # Both signals are header type — first one wins per (vendor, signal_type)
    assert len(out) == 1
    assert "cloudflare" in out[0].signal_value


def test_match_script_src():
    obs = RawObservation(
        headers=[], tls_issuer=None,
        script_srcs=["https://js.stripe.com/v3/"], link_hrefs=[], cookie_names=[],
    )
    fps = [_fp("stripe", _sig("script_src", r"https://js\.stripe\.com/"))]
    out = match_fingerprints(obs, fps)
    assert out and out[0].vendor_slug == "stripe"
    assert "js.stripe.com" in out[0].signal_value


def test_match_tls_issuer():
    obs = RawObservation(
        headers=[], tls_issuer="Cloudflare, Inc.",
        script_srcs=[], link_hrefs=[], cookie_names=[],
    )
    fps = [_fp("cf", _sig("tls_issuer", r"Cloudflare"))]
    out = match_fingerprints(obs, fps)
    assert out and out[0].signal_type == DetectionSignalType.tls_issuer


def test_match_cookie_name():
    obs = RawObservation(
        headers=[], tls_issuer=None, script_srcs=[], link_hrefs=[],
        cookie_names=["__stripe_mid", "_ga"],
    )
    fps = [_fp("stripe", _sig("cookie", r"^__stripe_"))]
    out = match_fingerprints(obs, fps)
    assert out and out[0].signal_value == "__stripe_mid"


def test_no_match_returns_empty():
    obs = RawObservation(
        headers=[("server", "nginx")], tls_issuer=None,
        script_srcs=[], link_hrefs=[], cookie_names=[],
    )
    fps = [_fp("cf", _sig("header", r"^cloudflare", name="server"))]
    assert match_fingerprints(obs, fps) == []
