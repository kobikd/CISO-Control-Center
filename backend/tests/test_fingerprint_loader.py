from pathlib import Path
import pytest
from app.scanning.fingerprint_loader import load_fingerprints, FingerprintEntry, CompiledSignal


def _write_yaml(tmp_path: Path, body: str) -> Path:
    p = tmp_path / "fp.yaml"
    p.write_text(body)
    return p


def test_load_compiles_signals(tmp_path):
    path = _write_yaml(tmp_path, """
- vendor_slug: cf
  vendor_name: Cloudflare
  criticality: tier_1
  signals:
    - { type: header, name: server, pattern: '^cloudflare' }
    - { type: tls_issuer, pattern: 'Cloudflare' }
""")
    fps = load_fingerprints(path)
    assert len(fps) == 1
    fp = fps[0]
    assert isinstance(fp, FingerprintEntry)
    assert fp.vendor_slug == "cf" and fp.vendor_name == "Cloudflare"
    assert fp.criticality == "tier_1"
    assert len(fp.signals) == 2
    assert all(isinstance(s, CompiledSignal) for s in fp.signals)
    assert fp.signals[0].pattern.match("cloudflare-nginx")


def test_load_defaults_criticality_to_tier_3(tmp_path):
    path = _write_yaml(tmp_path, """
- vendor_slug: x
  vendor_name: X
  signals: [{ type: header, name: server, pattern: 'x' }]
""")
    fps = load_fingerprints(path)
    assert fps[0].criticality == "tier_3"


def test_load_rejects_unknown_signal_type(tmp_path):
    path = _write_yaml(tmp_path, """
- vendor_slug: x
  vendor_name: X
  signals: [{ type: bogus, pattern: 'x' }]
""")
    with pytest.raises(ValueError, match="signal type"):
        load_fingerprints(path)


def test_load_rejects_header_without_name(tmp_path):
    path = _write_yaml(tmp_path, """
- vendor_slug: x
  vendor_name: X
  signals: [{ type: header, pattern: 'x' }]
""")
    with pytest.raises(ValueError, match="header signal requires 'name'"):
        load_fingerprints(path)


def test_load_default_catalog():
    from app.scanning.fingerprint_loader import load_default
    fps = load_default()
    assert len(fps) >= 20
    slugs = {fp.vendor_slug for fp in fps}
    assert "cloudflare" in slugs
    assert "stripe" in slugs
