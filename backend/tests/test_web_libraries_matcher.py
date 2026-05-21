import json
import os
from app.scanning.web_libraries import match_web_libraries, WebLibraryMatch


_FALLBACK = json.load(open(
    os.path.join(os.path.dirname(__file__), "..", "app", "scanning", "retire_js_fallback.json")
))


def _obs(script_srcs=None, link_hrefs=None):
    from app.scanning.web_recon import RawObservation
    return RawObservation(
        headers=[], tls_issuer=None,
        script_srcs=script_srcs or [], link_hrefs=link_hrefs or [],
        cookie_names=[],
    )


def test_uri_extractor_jquery_from_cdn():
    obs = _obs(script_srcs=["https://code.jquery.com/jquery-3.6.0.min.js"])
    matches = match_web_libraries(obs, asset_host="example.com", sri_map={}, db=_FALLBACK)
    assert len(matches) == 1
    m = matches[0]
    assert m.library_name == "jquery"
    assert m.version == "3.6.0"
    assert m.source_url == "https://code.jquery.com/jquery-3.6.0.min.js"


def test_no_match_returns_empty():
    obs = _obs(script_srcs=["https://example.com/analytics/random-tracker.js"])
    matches = match_web_libraries(obs, asset_host="example.com", sri_map={}, db=_FALLBACK)
    assert matches == []


def test_dedupe_same_lib_same_version_keeps_first_url():
    obs = _obs(script_srcs=[
        "https://code.jquery.com/jquery-3.6.0.min.js",
        "https://cdnjs.cloudflare.com/ajax/libs/jquery/3.6.0/jquery.min.js",
    ])
    matches = match_web_libraries(obs, asset_host="example.com", sri_map={}, db=_FALLBACK)
    assert len(matches) == 1
    assert matches[0].source_url == "https://code.jquery.com/jquery-3.6.0.min.js"


def test_link_href_css_detection():
    obs = _obs(link_hrefs=[
        "https://maxcdn.bootstrapcdn.com/bootstrap/3.3.7/css/bootstrap.min.css",
    ])
    matches = match_web_libraries(obs, asset_host="example.com", sri_map={}, db=_FALLBACK)
    assert any(m.library_name == "bootstrap" and m.version == "3.3.7" for m in matches)
