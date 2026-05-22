from app.scanning.web_recon import extract_navigation_links, filter_crawlable_urls


BASE = "https://example.com"
SUBPAGE_HTML = """
<html><body>
  <a href="/about">About</a>
  <a href="/contact">Contact</a>
  <a href="https://example.com/pricing">Pricing</a>
  <a href="https://api.example.com/v1">API subdomain</a>
  <a href="https://external.org/page">External - ignored</a>
  <a href="#">Fragment - ignored</a>
  <a href="mailto:hi@example.com">Mail - ignored</a>
</body></html>
"""


def test_extract_navigation_links_resolves_relative():
    links = extract_navigation_links(SUBPAGE_HTML, BASE)
    assert "https://example.com/about" in links
    assert "https://example.com/contact" in links


def test_extract_navigation_links_keeps_absolute_same_domain():
    links = extract_navigation_links(SUBPAGE_HTML, BASE)
    assert "https://example.com/pricing" in links


def test_extract_navigation_links_includes_subdomains():
    links = extract_navigation_links(SUBPAGE_HTML, BASE)
    assert "https://api.example.com/v1" in links


def test_extract_navigation_links_excludes_fragments_and_mailto():
    links = extract_navigation_links(SUBPAGE_HTML, BASE)
    assert all("#" not in l for l in links)
    assert all("mailto:" not in l for l in links)


def test_filter_crawlable_urls_excludes_external():
    links = [
        "https://example.com/about",
        "https://external.org/page",
    ]
    result = filter_crawlable_urls(links, BASE)
    assert "https://example.com/about/" in result or "https://example.com/about" in result
    assert "https://external.org/page" not in result


def test_filter_crawlable_urls_includes_subdomains():
    links = ["https://api.example.com/v1"]
    result = filter_crawlable_urls(links, BASE)
    assert len(result) == 1
    assert "api.example.com" in result[0]


def test_filter_crawlable_urls_deduplicates():
    links = ["https://example.com/about", "https://example.com/about"]
    result = filter_crawlable_urls(links, BASE)
    assert result.count(result[0]) == 1


def test_filter_crawlable_urls_respects_max_pages():
    links = [f"https://example.com/page{i}" for i in range(20)]
    result = filter_crawlable_urls(links, BASE, max_pages=3)
    assert len(result) == 3


def test_filter_crawlable_urls_excludes_base_url():
    links = [BASE, "https://example.com/about"]
    result = filter_crawlable_urls(links, BASE)
    assert BASE not in result
