from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from app.database import get_db
from app.auth.middleware import get_current_user
from app.models.intel import IntelAlert, IntelCategory
from app.models.user import User
from app.schemas.intel import IntelAlertOut, PaginatedIntelAlerts

router = APIRouter(prefix="/intel", tags=["intel"])

# Source adapters registry — expanded in Intel Hub pillar spec
REGISTERED_SOURCES = [
    {"name": "INCD", "url": "https://www.gov.il/en/departments/incd", "category": "advisory"},
    {"name": "CISA KEV", "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "category": "advisory"},
]


@router.get("/alerts", response_model=PaginatedIntelAlerts)
async def list_alerts(
    page: int = 1,
    per_page: int = 25,
    category: IntelCategory | None = None,
    source: str | None = None,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    q = select(IntelAlert)
    if category:
        q = q.where(IntelAlert.category == category)
    if source:
        q = q.where(IntelAlert.source_name == source)
    total = (await db.execute(select(func.count()).select_from(q.subquery()))).scalar_one()
    result = await db.execute(q.order_by(IntelAlert.ingested_at.desc()).offset((page - 1) * per_page).limit(per_page))
    return PaginatedIntelAlerts(data=list(result.scalars().all()), total=total, page=page, per_page=per_page)


@router.get("/alerts/{alert_id}", response_model=IntelAlertOut)
async def get_alert(
    alert_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    result = await db.execute(select(IntelAlert).where(IntelAlert.id == alert_id))
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


@router.get("/sources")
async def list_sources(_: User = Depends(get_current_user)):
    return {"data": REGISTERED_SOURCES}
