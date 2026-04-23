import logging
import pytest
from app.scanning.vendor_resolver import SBOMPackage, resolve_vendor


VENDORS = {"aws", "okta", "google", "microsoft", "stripe", "vmware"}


def pkg(name, ecosystem, cpe=None):
    return SBOMPackage(name=name, version="1.0.0", ecosystem=ecosystem,
                       cpe=cpe, purl=None, licenses=[])


def test_exact_match_wins(monkeypatch):
    from app.scanning import vendor_resolver
    monkeypatch.setitem(vendor_resolver.EXACT_MAP, ("pypi", "boto3"), "aws")
    assert resolve_vendor(pkg("boto3", "pypi"), VENDORS) == "aws"


def test_prefix_match():
    assert resolve_vendor(pkg("@aws-sdk/client-s3", "npm"), VENDORS) == "aws"


def test_cpe_match():
    p = pkg("unmapped-thing", "pypi",
            cpe="cpe:2.3:a:amazon:sdk:1.0:*:*:*:*:*:*:*")
    assert resolve_vendor(p, VENDORS) == "aws"


def test_cpe_alias_resolution():
    p = pkg("x", "pypi",
            cpe="cpe:2.3:a:google_llc:thing:1.0:*:*:*:*:*:*:*")
    assert resolve_vendor(p, VENDORS) == "google"


def test_no_match_returns_none():
    assert resolve_vendor(pkg("totally-random", "pypi"), VENDORS) is None


def test_cascade_exact_beats_prefix(monkeypatch, caplog):
    from app.scanning import vendor_resolver
    monkeypatch.setitem(vendor_resolver.EXACT_MAP, ("npm", "@aws-sdk/override"), "okta")
    caplog.set_level(logging.WARNING)
    assert resolve_vendor(pkg("@aws-sdk/override", "npm"), VENDORS) == "okta"
    # Conflict logged because prefix would say aws.
    assert any("resolver_conflict" in r.message for r in caplog.records)


def test_unknown_vendor_slug_ignored():
    # CPE says "stripe" but stripe not in vendors set → None.
    p = pkg("x", "pypi", cpe="cpe:2.3:a:not_in_vendors:y:1:*:*:*:*:*:*:*")
    assert resolve_vendor(p, {"aws"}) is None
