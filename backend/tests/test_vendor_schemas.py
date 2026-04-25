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


def test_vendor_create_accepts_valid_slug():
    from app.schemas.vendor import VendorCreate
    v = VendorCreate(name="Stripe", slug="stripe", criticality="tier_1")
    assert v.slug == "stripe"


def test_vendor_create_rejects_invalid_slug():
    import pytest
    from pydantic import ValidationError
    from app.schemas.vendor import VendorCreate
    with pytest.raises(ValidationError):
        VendorCreate(name="X", slug="Bad Slug!")


def test_vendor_create_defaults_criticality():
    from app.schemas.vendor import VendorCreate
    v = VendorCreate(name="x", slug="x")
    assert v.criticality.value == "tier_3"


def test_blast_radius_shape():
    from app.schemas.vendor import VendorBlastRadius
    br = VendorBlastRadius(libraries=12, detections=3)
    assert br.libraries == 12 and br.detections == 3
