import json
from pathlib import Path
from app.scanning.sbom_tool import parse_cyclonedx


FIXTURE = Path(__file__).parent / "fixtures" / "syft_output.json"


def test_parse_packages():
    sbom = parse_cyclonedx(json.loads(FIXTURE.read_text()))
    names = {p.name for p in sbom.packages}
    assert names == {"fastapi", "starlette", "boto3"}


def test_parse_edges_includes_starlette_as_transitive_of_fastapi():
    sbom = parse_cyclonedx(json.loads(FIXTURE.read_text()))
    edges = [(e.parent, e.child, e.depth) for e in sbom.edges]
    assert (("fastapi", "0.111.0"), ("starlette", "0.37.2"), 1) in edges


def test_parse_extracts_cpe_when_present():
    sbom = parse_cyclonedx(json.loads(FIXTURE.read_text()))
    boto = next(p for p in sbom.packages if p.name == "boto3")
    assert boto.cpe == "cpe:2.3:a:amazon:boto3:1.34.0:*:*:*:*:*:*:*"
    assert boto.purl == "pkg:pypi/boto3@1.34.0"


def test_parse_licenses_list():
    sbom = parse_cyclonedx(json.loads(FIXTURE.read_text()))
    star = next(p for p in sbom.packages if p.name == "starlette")
    assert star.licenses == ["BSD-3-Clause"]
