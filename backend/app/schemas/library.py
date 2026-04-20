from pydantic import BaseModel
from datetime import datetime
from app.models.library import Ecosystem


class LibraryOut(BaseModel):
    id: int
    asset_id: int
    name: str
    ecosystem: Ecosystem
    current_version: str | None
    latest_version: str | None
    license_type: str | None
    is_outdated: bool
    has_vulnerability: bool
    last_checked_at: datetime | None

    model_config = {"from_attributes": True}


class PaginatedLibraries(BaseModel):
    data: list[LibraryOut]
    total: int
    page: int
    per_page: int
