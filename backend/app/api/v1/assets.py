from collections import defaultdict
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, status, Response
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from app.database import get_db
from app.auth.middleware import get_current_user
from app.models.asset import Asset, AssetStatus, AssetType, ScanJob, ScanJobType
from app.models.detection import VendorDetection
from app.models.vendor import Vendor
from app.models.user import User
from app.schemas.asset import AssetCreate, AssetUpdate, AssetOut, PaginatedAssets
from app.schemas.vendor import VendorOut
from app.schemas.detection import VendorDetectionsGroup, SignalOut
from app.services.scan_dispatch import dispatch_scan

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

    if asset.type == AssetType.domain:
        job = ScanJob(asset_id=asset.id, type=ScanJobType.web_recon)
        db.add(job)
        await db.commit()
        await db.refresh(job)
        dispatch_scan(job, asset)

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
    job_type = ScanJobType.web_recon if asset.type == AssetType.domain else ScanJobType.sca
    job = ScanJob(asset_id=asset_id, type=job_type)
    db.add(job)
    await db.commit()
    await db.refresh(job)
    dispatch_scan(job, asset)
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


@router.get("/{asset_id}/detections", response_model=list[VendorDetectionsGroup])
async def list_asset_detections(
    asset_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    asset = (await db.execute(
        select(Asset).where(Asset.id == asset_id, Asset.deleted_at.is_(None))
    )).scalar_one_or_none()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")

    rows = (await db.execute(
        select(VendorDetection, Vendor)
        .join(Vendor, Vendor.id == VendorDetection.vendor_id)
        .where(VendorDetection.asset_id == asset_id)
    )).all()

    grouped: dict[int, list[VendorDetection]] = defaultdict(list)
    vendor_by_id: dict[int, Vendor] = {}
    for det, v in rows:
        grouped[v.id].append(det)
        vendor_by_id[v.id] = v

    return [
        VendorDetectionsGroup(
            vendor=VendorOut.model_validate(vendor_by_id[vid]),
            signals=[
                SignalOut(
                    type=d.signal_type.value,
                    value=d.signal_value,
                    first_seen_at=d.first_seen_at,
                    last_seen_at=d.last_seen_at,
                )
                for d in grouped[vid]
            ],
        )
        for vid in grouped
    ]
