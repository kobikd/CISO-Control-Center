from app.schemas.library import LibraryOut, MapVendorRequest
from app.models.library import Ecosystem, LicenseType


def test_library_out_includes_new_fields():
    lib = LibraryOut(
        id=1, asset_id=1, name="boto3", ecosystem=Ecosystem.pypi,
        current_version="1.34.0", latest_version="1.34.1",
        license_type=LicenseType.apache_2_0,
        is_outdated=True, has_vulnerability=False,
        is_eol=False, is_actively_exploited=True,
        vendor_id=7, parent_library_id=None, depth=0,
        last_checked_at=None,
    )
    d = lib.model_dump()
    assert d["license_type"] == "apache_2_0"
    assert d["is_actively_exploited"] is True
    assert d["depth"] == 0


def test_map_vendor_request():
    r = MapVendorRequest(vendor_id=7)
    assert r.vendor_id == 7
