from __future__ import annotations
import re
import subprocess
import json
from dataclasses import dataclass, field

from app.scanning.vendor_resolver import SBOMPackage

_PURL_RE = re.compile(r"^pkg:(?P<eco>[^/]+)/(?P<path>[^@]+)@(?P<ver>.+)$")

# Syft eco name -> our ecosystem enum key
_ECO_MAP = {
    "pypi": "pypi",
    "npm": "npm",
    "maven": "maven",
    "gem": "gem",
}


@dataclass
class SBOMEdge:
    parent: tuple[str, str]  # (name, version)
    child: tuple[str, str]
    depth: int


@dataclass
class SBOM:
    packages: list[SBOMPackage] = field(default_factory=list)
    edges: list[SBOMEdge] = field(default_factory=list)


def _parse_purl(purl: str) -> tuple[str, str, str] | None:
    m = _PURL_RE.match(purl or "")
    if not m:
        return None
    eco = _ECO_MAP.get(m.group("eco"))
    if not eco:
        return None
    name = m.group("path").split("/", 1)[-1]  # strip namespace for lookup key
    return eco, name, m.group("ver")


def _ref_to_key(components_by_ref: dict[str, dict], ref: str) -> tuple[str, str] | None:
    c = components_by_ref.get(ref)
    if not c:
        return None
    return (c["name"], c.get("version", ""))


def parse_cyclonedx(doc: dict) -> SBOM:
    packages: list[SBOMPackage] = []
    components_by_ref: dict[str, dict] = {}

    for c in doc.get("components", []):
        ref = c.get("bom-ref") or c.get("purl") or c["name"]
        components_by_ref[ref] = c
        licenses = [
            (l.get("license") or {}).get("id")
            for l in c.get("licenses", [])
            if (l.get("license") or {}).get("id")
        ]
        parsed = _parse_purl(c.get("purl", ""))
        ecosystem = parsed[0] if parsed else "pypi"
        packages.append(SBOMPackage(
            name=c["name"],
            version=c.get("version", ""),
            ecosystem=ecosystem,
            cpe=c.get("cpe"),
            purl=c.get("purl"),
            licenses=licenses,
        ))

    # Compute edges with depth via BFS from roots.
    deps_by_ref: dict[str, list[str]] = {
        d["ref"]: d.get("dependsOn", []) for d in doc.get("dependencies", [])
    }

    # depth 0 is every component; depth increases with each step down a depends-on chain.
    depth_of: dict[tuple[str, str], int] = {
        (c["name"], c.get("version", "")): 0 for c in doc.get("components", [])
    }
    edges: list[SBOMEdge] = []
    queue: list[tuple[str, int]] = [(r, 0) for r in deps_by_ref.keys()]
    seen: set[tuple[str, str]] = set()
    while queue:
        ref, depth = queue.pop(0)
        parent_key = _ref_to_key(components_by_ref, ref)
        if not parent_key:
            continue
        for child_ref in deps_by_ref.get(ref, []):
            child_key = _ref_to_key(components_by_ref, child_ref)
            if not child_key:
                continue
            edge = (parent_key, child_key)
            if edge in seen:
                continue
            seen.add(edge)
            child_depth = depth + 1
            depth_of[child_key] = max(depth_of.get(child_key, 0), child_depth)
            edges.append(SBOMEdge(parent=parent_key, child=child_key, depth=child_depth))
            queue.append((child_ref, child_depth))
    return SBOM(packages=packages, edges=edges)


def generate(asset_target: str) -> SBOM:
    """Invoke `syft <target> -o cyclonedx-json` and parse the result."""
    proc = subprocess.run(
        ["syft", asset_target, "-o", "cyclonedx-json"],
        capture_output=True, text=True, check=True,
    )
    return parse_cyclonedx(json.loads(proc.stdout))
