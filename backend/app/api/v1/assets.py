from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, status, Response
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from app.database import get_db
from app.auth.middleware import get_current_user
from app.models.asset import Asset, AssetStatus, ScanJob, ScanJobType
from app.models.user import User
from app.schemas.asset import AssetCreate, AssetUpdate, AssetOut, PaginatedAssets

router = APIRouter(prefix="/assets", tags=["assets"])


@router.get("", response_model=PaginatedAssets)
async def list_assets(
    page: int = 1,
    per_page: int = 25,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    q = select(Asset).where(Asset.deleted_at.is_(None))
    total_result = await db.execute(select(func.count()).select_from(q.subquery()))
    total = total_result.scalar_one()
    result = await db.execute(q.offset((page - 1) * per_page).limit(per_page))
    assets = result.scalars().all()
    return PaginatedAssets(data=list(assets), total=total, page=page, per_page=per_page)


@router.post("", response_model=AssetOut, status_code=status.HTTP_201_CREATED)
async def create_asset(
    body: AssetCreate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    asset = Asset(**body.model_dump())
    db.add(asset)
    await db.commit()
    await db.refresh(asset)
    return asset


@router.get("/{asset_id}", response_model=AssetOut)
async def get_asset(
    asset_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    result = await db.execute(select(Asset).where(Asset.id == asset_id, Asset.deleted_at.is_(None)))
    asset = result.scalar_one_or_none()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    return asset


@router.patch("/{asset_id}", response_model=AssetOut)
async def update_asset(
    asset_id: int,
    body: AssetUpdate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    result = await db.execute(select(Asset).where(Asset.id == asset_id, Asset.deleted_at.is_(None)))
    asset = result.scalar_one_or_none()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    for field, value in body.model_dump(exclude_none=True).items():
        setattr(asset, field, value)
    await db.commit()
    await db.refresh(asset)
    return asset


@router.delete("/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_asset(
    asset_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    result = await db.execute(select(Asset).where(Asset.id == asset_id, Asset.deleted_at.is_(None)))
    asset = result.scalar_one_or_none()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    asset.deleted_at = datetime.utcnow()
    await db.commit()


@router.post("/{asset_id}/scan", status_code=status.HTTP_202_ACCEPTED)
async def trigger_scan(
    asset_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    result = await db.execute(select(Asset).where(Asset.id == asset_id, Asset.deleted_at.is_(None)))
    asset = result.scalar_one_or_none()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    job = ScanJob(asset_id=asset_id, type=ScanJobType.vuln_scan)
    db.add(job)
    await db.commit()
    await db.refresh(job)
    # Celery task enqueue — implemented in Asset Scanning pillar spec
    return {"scan_job_id": job.id, "status": "pending"}


@router.get("/{asset_id}/scan-jobs")
async def list_scan_jobs(
    asset_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    result = await db.execute(select(Asset).where(Asset.id == asset_id, Asset.deleted_at.is_(None)))
    if not result.scalar_one_or_none():
        raise HTTPException(status_code=404, detail="Asset not found")
    jobs_result = await db.execute(
        select(ScanJob).where(ScanJob.asset_id == asset_id).order_by(ScanJob.id.desc())
    )
    jobs = jobs_result.scalars().all()
    return {"data": [{"id": j.id, "type": j.type, "status": j.status, "started_at": j.started_at, "completed_at": j.completed_at} for j in jobs]}
