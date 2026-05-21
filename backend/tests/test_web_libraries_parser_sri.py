from app.scanning.web_recon import parse_html_assets


def test_script_with_integrity_returns_sri_true():
    html = '<html><body><script src="https://cdn.example.com/a.js" integrity="sha384-abc"></script></body></html>'
    scripts, links, sri = parse_html_assets(html)
    assert "https://cdn.example.com/a.js" in scripts
    assert sri.get("https://cdn.example.com/a.js") is True


def test_script_without_integrity_returns_sri_false():
    html = '<html><body><script src="https://cdn.example.com/b.js"></script></body></html>'
    scripts, links, sri = parse_html_assets(html)
    assert sri.get("https://cdn.example.com/b.js") is False


def test_link_with_integrity_returns_sri_true():
    html = '<html><head><link rel="stylesheet" href="https://cdn.example.com/x.css" integrity="sha384-xyz"></head></html>'
    scripts, links, sri = parse_html_assets(html)
    assert "https://cdn.example.com/x.css" in links
    assert sri.get("https://cdn.example.com/x.css") is True


def test_empty_integrity_attr_is_false():
    html = '<script src="https://cdn.example.com/c.js" integrity=""></script>'
    scripts, links, sri = parse_html_assets(html)
    assert sri.get("https://cdn.example.com/c.js") is False
