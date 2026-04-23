from __future__ import annotations
from dataclasses import dataclass
from typing import Optional
import logging
import re

from app.scanning.prefix_rules import PREFIX_RULES, CPE_VENDOR_ALIASES

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class SBOMPackage:
    name: str
    version: str
    ecosystem: str
    cpe: Optional[str]
    purl: Optional[str]
    licenses: list[str]


# (ecosystem, normalized_package_name) -> vendor slug.
# Populated at worker startup from vendor_package_mappings table.
EXACT_MAP: dict[tuple[str, str], str] = {}


_CPE_RE = re.compile(r"^cpe:2\.3:a:([^:]+):")


def _match_exact(pkg: SBOMPackage) -> Optional[str]:
    return EXACT_MAP.get((pkg.ecosystem, pkg.name))


def _match_prefix(pkg: SBOMPackage) -> Optional[str]:
    for eco, rx, slug in PREFIX_RULES:
        if eco == pkg.ecosystem and rx.match(pkg.name):
            return slug
    return None


def _match_cpe(pkg: SBOMPackage) -> Optional[str]:
    if not pkg.cpe:
        return None
    m = _CPE_RE.match(pkg.cpe)
    if not m:
        return None
    raw = m.group(1).lower()
    return CPE_VENDOR_ALIASES.get(raw, raw)


def resolve_vendor(pkg: SBOMPackage, vendor_slugs: set[str]) -> Optional[str]:
    """Return the vendor slug (present in `vendor_slugs`) for `pkg`, or None.

    Cascade: exact > prefix > CPE. First non-empty tier wins. If later tiers
    would have picked a *different* slug, log `resolver_conflict` — silent
    disagreement is the failure mode.
    """
    hits: list[tuple[str, str]] = []

    for label, fn in (("exact", _match_exact), ("prefix", _match_prefix), ("cpe", _match_cpe)):
        slug = fn(pkg)
        if slug and slug in vendor_slugs:
            hits.append((label, slug))

    if not hits:
        return None

    chosen = hits[0][1]
    others = {h[1] for h in hits[1:] if h[1] != chosen}
    if others:
        log.warning(
            "resolver_conflict pkg=%s:%s chosen=%s other=%s",
            pkg.ecosystem, pkg.name, chosen, sorted(others),
        )
    return chosen
