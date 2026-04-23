import re
from app.models.library import LicenseType

_SPDX_MAP = {
    "mit": LicenseType.mit,
    "mit license": LicenseType.mit,
    "apache-2.0": LicenseType.apache_2_0,
    "apache 2.0": LicenseType.apache_2_0,
    "apache license 2.0": LicenseType.apache_2_0,
    "bsd-3-clause": LicenseType.bsd_3_clause,
    "bsd 3-clause": LicenseType.bsd_3_clause,
    "bsd-2-clause": LicenseType.bsd_2_clause,
    "bsd 2-clause": LicenseType.bsd_2_clause,
    "isc": LicenseType.isc,
    "mpl-2.0": LicenseType.mpl_2_0,
    "mpl 2.0": LicenseType.mpl_2_0,
    "unlicense": LicenseType.unlicense,
    "proprietary": LicenseType.proprietary,
}

# Contamination priority — strongest copyleft wins in multi-license packages.
_PRIORITY = [
    LicenseType.agpl,
    LicenseType.gpl_3,
    LicenseType.gpl_2,
    LicenseType.lgpl,
    LicenseType.mpl_2_0,
]


def _classify_single(s: str) -> LicenseType:
    s = s.strip().lower()
    if not s:
        return LicenseType.unknown
    if s in _SPDX_MAP:
        return _SPDX_MAP[s]
    if re.match(r"^agpl", s):
        return LicenseType.agpl
    if re.match(r"^gpl-3", s) or "gplv3" in s or re.match(r"^gpl 3", s):
        return LicenseType.gpl_3
    if re.match(r"^gpl-2", s) or "gplv2" in s or re.match(r"^gpl 2", s):
        return LicenseType.gpl_2
    if re.match(r"^lgpl", s):
        return LicenseType.lgpl
    return LicenseType.unknown


def to_enum(raw_licenses: list[str]) -> LicenseType:
    """Return the most-contaminating license in the list; unknown if empty."""
    classified = [_classify_single(s) for s in raw_licenses]
    for priority in _PRIORITY:
        if priority in classified:
            return priority
    for c in classified:
        if c != LicenseType.unknown:
            return c
    return LicenseType.unknown
