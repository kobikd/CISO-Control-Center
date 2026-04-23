from datetime import datetime
from pydantic import BaseModel
from app.models.vendor import VendorCriticality, BreachStatus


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
