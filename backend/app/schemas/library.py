from pydantic import BaseModel
from datetime import datetime
from app.models.library import Ecosystem, LicenseType


class LibraryOut(BaseModel):
    id: int
    asset_id: int
    name: str
    ecosystem: Ecosystem
    current_version: str | None
    latest_version: str | None
    license_type: LicenseType
    is_outdated: bool
    has_vulnerability: bool
    is_eol: bool
    is_actively_exploited: bool
    vendor_id: int | None
    parent_library_id: int | None
    depth: int
    last_checked_at: datetime | None

    model_config = {"from_attributes": True}


class PaginatedLibraries(BaseModel):
    data: list[LibraryOut]
    total: int
    page: int
    per_page: int


class MapVendorRequest(BaseModel):
    vendor_id: int
