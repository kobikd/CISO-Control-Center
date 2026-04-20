from pydantic import BaseModel
from datetime import datetime
from app.models.intel import IntelCategory


class IntelAlertOut(BaseModel):
    id: int
    source_name: str
    source_url: str | None
    title: str
    link: str | None
    summary: str | None
    category: IntelCategory
    published_at: datetime | None
    ingested_at: datetime

    model_config = {"from_attributes": True}


class PaginatedIntelAlerts(BaseModel):
    data: list[IntelAlertOut]
    total: int
    page: int
    per_page: int
