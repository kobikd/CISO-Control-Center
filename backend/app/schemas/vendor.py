import re
from datetime import datetime
from pydantic import BaseModel, field_validator
from app.models.vendor import VendorCriticality, BreachStatus

_SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")


class VendorOut(BaseModel):
    id: int
    name: str
    slug: str
    website: str | None
    criticality: VendorCriticality
    breach_status: BreachStatus
    breach_disclosed_at: datetime | None
    breach_notes: str | None

    model_config = {"from_attributes": True}


class VendorDetail(VendorOut):
    blast_radius_assets: int
    blast_radius_teams: int
    kev_matches: int


class VendorPatch(BaseModel):
    criticality: VendorCriticality | None = None
    breach_status: BreachStatus | None = None
    breach_notes: str | None = None
    website: str | None = None


class PaginatedVendors(BaseModel):
    data: list[VendorOut]
    total: int
    page: int
    per_page: int


class VendorCreate(BaseModel):
    name: str
    slug: str
    website: str | None = None
    criticality: VendorCriticality = VendorCriticality.tier_3

    @field_validator("slug")
    @classmethod
    def _slug_format(cls, v: str) -> str:
        if not _SLUG_RE.match(v):
            raise ValueError("slug must be lowercase alphanumerics separated by hyphens")
        return v


class VendorBlastRadius(BaseModel):
    libraries: int
    detections: int
