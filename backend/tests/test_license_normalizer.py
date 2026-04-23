import pytest
from app.scanning.license_normalizer import to_enum
from app.models.library import LicenseType


@pytest.mark.parametrize("raw,expected", [
    (["MIT"], LicenseType.mit),
    (["MIT License"], LicenseType.mit),
    (["Apache-2.0"], LicenseType.apache_2_0),
    (["apache 2.0"], LicenseType.apache_2_0),
    (["BSD-3-Clause"], LicenseType.bsd_3_clause),
    (["BSD-2-Clause"], LicenseType.bsd_2_clause),
    (["ISC"], LicenseType.isc),
    (["GPL-2.0"], LicenseType.gpl_2),
    (["GPL-3.0-only"], LicenseType.gpl_3),
    (["LGPL-2.1"], LicenseType.lgpl),
    (["AGPL-3.0"], LicenseType.agpl),
    (["MPL-2.0"], LicenseType.mpl_2_0),
    (["Unlicense"], LicenseType.unlicense),
    (["Proprietary"], LicenseType.proprietary),
    (["SEE LICENSE IN file"], LicenseType.unknown),
    ([], LicenseType.unknown),
    (["Unknown weird thing"], LicenseType.unknown),
])
def test_to_enum(raw, expected):
    assert to_enum(raw) == expected


def test_gpl_wins_in_dual_license():
    # GPL classification should "contaminate" — if any entry is GPL, pick GPL.
    assert to_enum(["MIT", "GPL-3.0"]) == LicenseType.gpl_3
    assert to_enum(["Apache-2.0", "AGPL-3.0"]) == LicenseType.agpl
