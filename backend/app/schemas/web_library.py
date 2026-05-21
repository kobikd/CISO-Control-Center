from datetime import datetime
from pydantic import BaseModel, ConfigDict


class WebLibraryVulnOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    identifier: str
    severity: str
    summary: str
    info_url: str | None = None


class WebLibraryPageAppearanceOut(BaseModel):
    url: str
    first_seen_at: datetime
    last_seen_at: datetime


class WebLibraryOut(BaseModel):
    """Deep shape for drawer and single-row detail."""
    model_config = ConfigDict(from_attributes=True)
    id: int
    library_name: str
    display_name: str
    version: str | None
    repository_url: str | None
    homepage_url: str | None
    is_self_hosted: bool
    has_sri: bool
    source_url: str
    is_vulnerable: bool
    severity_max: str | None
    first_seen_at: datetime
    last_seen_at: datetime
    vulnerabilities: list[WebLibraryVulnOut] = []
    page_appearances: list[WebLibraryPageAppearanceOut] = []


class WebLibraryAssetSummary(BaseModel):
    id: int
    name: str
    url: str | None


class WebLibraryListItem(BaseModel):
    """Flat shape for global list table."""
    id: int
    asset: WebLibraryAssetSummary
    library_name: str
    display_name: str
    version: str | None
    is_vulnerable: bool
    severity_max: str | None
    vulnerability_count: int
    is_self_hosted: bool
    has_sri: bool
    last_seen_at: datetime


class WebLibraryListResponse(BaseModel):
    items: list[WebLibraryListItem]
    total: int
    page: int
    page_size: int


class WebLibrariesForAssetResponse(BaseModel):
    libraries: list[WebLibraryOut]
