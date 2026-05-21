import httpx
import pytest
from app.scanning.web_recon import _extract_cn, parse_html_assets, build_observation_from_response


def test_extract_cn_picks_cn_field():
    issuer = (
        (("organizationName", "Cloudflare, Inc."),),
        (("commonName", "Cloudflare Inc ECC CA-3"),),
    )
    assert _extract_cn(issuer) == "Cloudflare Inc ECC CA-3"


def test_extract_cn_falls_back_to_org():
    issuer = ((("organizationName", "Let's Encrypt"),),)
    assert _extract_cn(issuer) == "Let's Encrypt"


def test_extract_cn_empty():
    assert _extract_cn(()) is None


def test_parse_html_assets_extracts_script_and_link():
    html = """
    <html><head>
      <script src="https://js.stripe.com/v3"></script>
      <script>inline — no src</script>
      <link rel="stylesheet" href="https://cdn.example.com/x.css">
    </head><body>
      <script src="//cdn.segment.com/analytics.js"></script>
    </body></html>
    """
    scripts, links, _ = parse_html_assets(html)
    assert "https://js.stripe.com/v3" in scripts
    assert "//cdn.segment.com/analytics.js" in scripts
    assert "https://cdn.example.com/x.css" in links


@pytest.mark.asyncio
async def test_build_observation_from_response_collects_headers_cookies_html():
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers=[
                ("server", "cloudflare-nginx"),
                ("cf-ray", "8a1f3c"),
                ("set-cookie", "__stripe_mid=abc; Path=/"),
                ("set-cookie", "_ga=GA1.2.x; Path=/"),
            ],
            content=b'<html><head><script src="https://js.stripe.com/v3"></script></head></html>',
        )

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as http:
        resp = await http.get("https://x.local/")
    obs, _sri = build_observation_from_response(resp, tls_issuer=None)
    header_map = {k.lower(): v for k, v in obs.headers}
    assert header_map.get("server") == "cloudflare-nginx"
    assert "https://js.stripe.com/v3" in obs.script_srcs
    assert "__stripe_mid" in obs.cookie_names
    assert "_ga" in obs.cookie_names
