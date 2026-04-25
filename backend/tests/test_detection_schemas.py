from datetime import datetime
from app.schemas.detection import SignalOut, VendorDetectionsGroup


def test_signal_out_shape():
    s = SignalOut(
        type="header", value="cf-ray",
        first_seen_at=datetime.utcnow(), last_seen_at=datetime.utcnow(),
    )
    assert s.type == "header"


def test_group_shape():
    from app.schemas.vendor import VendorOut
    v = VendorOut(
        id=1, name="Cloudflare", slug="cf", website=None,
        criticality="tier_1", breach_status="none",
        breach_disclosed_at=None, breach_notes=None,
    )
    g = VendorDetectionsGroup(vendor=v, signals=[])
    assert g.vendor.slug == "cf"
