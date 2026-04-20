from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from app.database import get_db
from app.auth.middleware import get_current_user
from app.models.vulnerability import Vulnerability, VulnSeverity, VulnStatus
from app.models.user import User
from app.schemas.vulnerability import VulnerabilityOut, VulnerabilityStatusUpdate, PaginatedVulnerabilities

router = APIRouter(prefix="/vulnerabilities", tags=["vulnerabilities"])


@router.get("", response_model=PaginatedVulnerabilities)
async def list_vulnerabilities(
    page: int = 1,
    per_page: int = 25,
    severity: VulnSeverity | None = None,
    status: VulnStatus | None = None,
    asset_id: int | None = None,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    q = select(Vulnerability)
    if severity:
        q = q.where(Vulnerability.severity == severity)
    if status:
        q = q.where(Vulnerability.status == status)
    if asset_id:
        q = q.where(Vulnerability.asset_id == asset_id)
    total = (await db.execute(select(func.count()).select_from(q.subquery()))).scalar_one()
    result = await db.execute(q.offset((page - 1) * per_page).limit(per_page))
    return PaginatedVulnerabilities(data=list(result.scalars().all()), total=total, page=page, per_page=per_page)


@router.get("/{vuln_id}", response_model=VulnerabilityOut)
async def get_vulnerability(
    vuln_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    result = await db.execute(select(Vulnerability).where(Vulnerability.id == vuln_id))
    vuln = result.scalar_one_or_none()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    return vuln


@router.patch("/{vuln_id}", response_model=VulnerabilityOut)
async def update_vulnerability_status(
    vuln_id: int,
    body: VulnerabilityStatusUpdate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    result = await db.execute(select(Vulnerability).where(Vulnerability.id == vuln_id))
    vuln = result.scalar_one_or_none()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    vuln.status = body.status
    if body.status == VulnStatus.fixed:
        vuln.resolved_at = datetime.utcnow()
    await db.commit()
    await db.refresh(vuln)
    return vuln
