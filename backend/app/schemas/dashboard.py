from datetime import datetime
from pydantic import BaseModel


class IncidentBannerPayload(BaseModel):
    vendor_slug: str
    vendor_name: str
    title: str | None
    blast_radius_assets: int
    blast_radius_teams: int
    disclosed_at: datetime | None
    owning_team_name: str | None
    owning_team_slack: str | None


class TierStats(BaseModel):
    tier_1_vendors: int
    active_breaches: int
    kev_matches: int
    unowned_libraries: int


class VendorRow(BaseModel):
    id: int
    name: str
    slug: str
    tier: str
    breach_status: str
    blast_radius_assets: int
    detected_assets: int
    teams: int
    kev_count: int


class MatrixCell(BaseModel):
    vendor_id: int
    vendor_name: str
    tier: str
    has_breach: bool
    kev_count: int
    has_eol: bool
    has_gpl: bool
    assets: int
    teams: int


class SupplyChainDashboard(BaseModel):
    active_incident: IncidentBannerPayload | None
    tier_stats: TierStats
    vendors: list[VendorRow]
    matrix: list[MatrixCell]
