from fastapi import APIRouter, Depends
from pydantic import BaseModel
from app.auth.middleware import require_admin
from app.models.user import User

router = APIRouter(prefix="/settings", tags=["settings"])

# In-memory settings store — replace with DB table in a future iteration
_settings: dict = {
    "default_scan_interval_hours": 24,
    "webhook_slack_url": "",
    "webhook_teams_url": "",
    "notifications_enabled": False,
}


class SettingsUpdate(BaseModel):
    default_scan_interval_hours: int | None = None
    webhook_slack_url: str | None = None
    webhook_teams_url: str | None = None
    notifications_enabled: bool | None = None


@router.get("")
async def get_settings(_: User = Depends(require_admin)):
    return _settings


@router.patch("")
async def update_settings(body: SettingsUpdate, _: User = Depends(require_admin)):
    for field, value in body.model_dump(exclude_none=True).items():
        _settings[field] = value
    return _settings
