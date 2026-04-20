from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from app.database import get_db
from app.auth.middleware import get_current_user
from app.models.asset import Asset, ScanJob
from app.models.vulnerability import Vulnerability, VulnSeverity, VulnStatus
from app.models.user import User

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/summary")
async def summary(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    total_assets = (await db.execute(
        select(func.count(Asset.id)).where(Asset.deleted_at.is_(None))
    )).scalar_one()

    async def count_open(severity: VulnSeverity) -> int:
        return (await db.execute(
            select(func.count(Vulnerability.id)).where(
                Vulnerability.severity == severity,
                Vulnerability.status == VulnStatus.open,
            )
        )).scalar_one()

    return {
        "total_assets": total_assets,
        "open_critical": await count_open(VulnSeverity.critical),
        "open_high": await count_open(VulnSeverity.high),
        "open_medium": await count_open(VulnSeverity.medium),
        "open_low": await count_open(VulnSeverity.low),
    }


@router.get("/recent-activity")
async def recent_activity(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    jobs_result = await db.execute(
        select(ScanJob).order_by(ScanJob.id.desc()).limit(20)
    )
    jobs = jobs_result.scalars().all()
    return {
        "data": [
            {
                "type": "scan_job",
                "asset_id": j.asset_id,
                "scan_type": j.type,
                "status": j.status,
                "completed_at": j.completed_at,
            }
            for j in jobs
        ]
    }
