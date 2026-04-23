from app.schemas.vendor import VendorOut, VendorPatch
from app.models.vendor import VendorCriticality, BreachStatus


def test_vendor_out_serializes():
    v = VendorOut(
        id=1, name="Okta", slug="okta", website=None,
        criticality=VendorCriticality.tier_1,
        breach_status=BreachStatus.active_incident,
        breach_disclosed_at=None, breach_notes="leak",
    )
    d = v.model_dump()
    assert d["breach_status"] == "active_incident"
    assert d["criticality"] == "tier_1"


def test_vendor_patch_optional_fields():
    p = VendorPatch(breach_status=BreachStatus.none)
    assert p.model_dump(exclude_unset=True) == {"breach_status": "none"}
