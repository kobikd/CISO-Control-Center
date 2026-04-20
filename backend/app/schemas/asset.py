from pydantic import BaseModel
from datetime import datetime
from app.models.asset import AssetType, AssetStatus


class AssetCreate(BaseModel):
    name: str
    url: str | None = None
    ip_range: str | None = None
    type: AssetType
    scan_interval_hours: int = 24


class AssetUpdate(BaseModel):
    name: str | None = None
    status: AssetStatus | None = None
    scan_interval_hours: int | None = None


class AssetOut(BaseModel):
    id: int
    name: str
    url: str | None
    ip_range: str | None
    type: AssetType
    status: AssetStatus
    scan_interval_hours: int
    last_scan_at: datetime | None
    next_scan_at: datetime | None
    created_at: datetime

    model_config = {"from_attributes": True}


class PaginatedAssets(BaseModel):
    data: list[AssetOut]
    total: int
    page: int
    per_page: int
