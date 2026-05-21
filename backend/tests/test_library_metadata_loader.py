from app.scanning.library_metadata import load_metadata, lookup


def test_load_metadata_returns_dict_keyed_by_name():
    md = load_metadata()
    assert "jquery" in md
    name, repo, homepage = md["jquery"]
    assert name == "jQuery"
    assert "github.com" in repo
    assert "jquery.com" in homepage


def test_lookup_unknown_returns_fallback_display_name_and_nulls():
    name, repo, homepage = lookup("unknown-lib-xyz")
    assert name == "unknown-lib-xyz"
    assert repo is None
    assert homepage is None


def test_lookup_known_returns_metadata():
    name, repo, homepage = lookup("react")
    assert name == "React"
    assert "github.com/facebook/react" in repo
