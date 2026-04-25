from datetime import datetime
from pydantic import BaseModel
from app.schemas.vendor import VendorOut


class SignalOut(BaseModel):
    type: str
    value: str
    first_seen_at: datetime
    last_seen_at: datetime


class VendorDetectionsGroup(BaseModel):
    vendor: VendorOut
    signals: list[SignalOut]
