import json
import os

from app.scanning.web_libraries import resolve_vulnerabilities, ResolvedVuln

_FALLBACK = json.load(open(
    os.path.join(os.path.dirname(__file__), "..", "app", "scanning", "retire_js_fallback.json")
))


def test_resolve_returns_vuln_when_version_in_range():
    vulns = resolve_vulnerabilities("jquery", "1.7.0", _FALLBACK)
    assert any(v.identifier == "CVE-2020-11022" or v.identifier == "CVE-2012-6708" for v in vulns)


def test_resolve_returns_empty_when_version_above_all_ranges():
    vulns = resolve_vulnerabilities("jquery", "99.0.0", _FALLBACK)
    assert vulns == []


def test_resolve_returns_empty_when_lib_unknown():
    vulns = resolve_vulnerabilities("totally-unknown-lib", "1.0.0", _FALLBACK)
    assert vulns == []


def test_resolve_returns_empty_when_version_is_none():
    vulns = resolve_vulnerabilities("jquery", None, _FALLBACK)
    assert vulns == []


def test_resolve_picks_severity_from_retire_entry():
    vulns = resolve_vulnerabilities("jquery", "1.8.0", _FALLBACK)
    assert all(v.severity in ("low", "medium", "high", "critical") for v in vulns)


def test_resolve_unparseable_version_returns_empty_and_does_not_raise():
    vulns = resolve_vulnerabilities("jquery", "not-a-version", _FALLBACK)
    assert vulns == []
