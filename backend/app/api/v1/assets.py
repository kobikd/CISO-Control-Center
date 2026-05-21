import os
import re
from collections import defaultdict
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, status, Response
from fastapi.responses import FileResponse
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from app.database import get_db
from app.auth.middleware import get_current_user
from app.models.asset import Asset, AssetStatus, AssetType, ScanJob, ScanJobType, ScanPageResult
from app.models.detection import VendorDetection
from app.models.vendor import Vendor
from app.models.user import User
from app.schemas.asset import AssetCreate, AssetUpdate, AssetOut, PaginatedAssets
from app.schemas.vendor import VendorOut
from app.schemas.detection import VendorDetectionsGroup, SignalOut
from app.schemas.web_library import (
    WebLibrariesForAssetResponse, WebLibraryOut, WebLibraryVulnOut, WebLibraryPageAppearanceOut,
)
from app.services.scan_dispatch import dispatch_scan
from app.scanning.web_recon import SCREENSHOTS_DIR
from app.scanning.library_metadata import lookup as lookup_library_metadata
from app.models.web_library import WebLibrary, Severity
from sqlalchemy.orm import selectinload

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
    return {"data": [{"id": j.id, "type": j.type, "status": j.status, "started_at": j.started_at, "completed_at": j.completed_at, "error_message": j.error_message} for j in jobs]}


@router.get("/{asset_id}/scan-jobs/{job_id}/pages")
async def list_scan_pages(
    asset_id: int,
    job_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    asset = (await db.execute(select(Asset).where(Asset.id == asset_id, Asset.deleted_at.is_(None)))).scalar_one_or_none()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    job = (await db.execute(select(ScanJob).where(ScanJob.id == job_id, ScanJob.asset_id == asset_id))).scalar_one_or_none()
    if not job:
        raise HTTPException(status_code=404, detail="Scan job not found")
    pages = (await db.execute(
        select(ScanPageResult).where(ScanPageResult.scan_job_id == job_id).order_by(ScanPageResult.id)
    )).scalars().all()
    return {"data": [
        {
            "id": p.id,
            "url": p.url,
            "http_status": p.http_status,
            "detections_count": p.detections_count,
            "screenshot_url": (
                f"/api/v1/assets/{asset_id}/screenshots/{job_id}/{os.path.basename(p.screenshot_path)}"
                if p.screenshot_path else None
            ),
            "error": p.error,
            "scanned_at": p.scanned_at,
        }
        for p in pages
    ]}


@router.get("/{asset_id}/screenshots/{job_id}/{filename}")
async def get_screenshot(
    asset_id: int,
    job_id: int,
    filename: str,
    _: User = Depends(get_current_user),
):
    if not re.fullmatch(r"\d{3}\.png", filename):
        raise HTTPException(status_code=400, detail="Invalid filename")
    path = os.path.join(SCREENSHOTS_DIR, str(job_id), filename)
    if not os.path.exists(path):
        raise HTTPException(status_code=404, detail="Screenshot not found")
    return FileResponse(path, media_type="image/png")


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


_SEV_RANK = {None: 0, Severity.low: 1, Severity.medium: 2, Severity.high: 3, Severity.critical: 4}


@router.get("/{asset_id}/web-libraries", response_model=WebLibrariesForAssetResponse)
async def list_asset_web_libraries(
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
        select(WebLibrary)
        .where(WebLibrary.asset_id == asset_id)
        .options(
            selectinload(WebLibrary.vulnerabilities),
            selectinload(WebLibrary.page_appearances),
        )
    )).scalars().all()

    # Resolve scan_page_result_id -> url for page_appearances
    page_ids = {ap.scan_page_result_id for r in rows for ap in r.page_appearances}
    url_by_page_id: dict[int, str] = {}
    if page_ids:
        page_rows = (await db.execute(
            select(ScanPageResult.id, ScanPageResult.url).where(ScanPageResult.id.in_(page_ids))
        )).all()
        url_by_page_id = {pid: url for pid, url in page_rows}

    def to_out(lib: WebLibrary) -> WebLibraryOut:
        display_name, _repo, _hp = lookup_library_metadata(lib.library_name)
        return WebLibraryOut(
            id=lib.id,
            library_name=lib.library_name,
            display_name=display_name,
            version=lib.version,
            repository_url=lib.repository_url,
            homepage_url=lib.homepage_url,
            is_self_hosted=lib.is_self_hosted,
            has_sri=lib.has_sri,
            source_url=lib.source_url,
            is_vulnerable=lib.is_vulnerable,
            severity_max=lib.severity_max.value if lib.severity_max else None,
            first_seen_at=lib.first_seen_at,
            last_seen_at=lib.last_seen_at,
            vulnerabilities=[
                WebLibraryVulnOut(
                    identifier=v.identifier, severity=v.severity.value,
                    summary=v.summary, info_url=v.info_url,
                )
                for v in lib.vulnerabilities
            ],
            page_appearances=[
                WebLibraryPageAppearanceOut(
                    url=url_by_page_id.get(ap.scan_page_result_id, ""),
                    first_seen_at=ap.first_seen_at,
                    last_seen_at=ap.last_seen_at,
                )
                for ap in lib.page_appearances
                if url_by_page_id.get(ap.scan_page_result_id)
            ],
        )

    libs_out = [to_out(r) for r in rows]
    libs_out.sort(key=lambda l: (
        -_SEV_RANK[Severity(l.severity_max) if l.severity_max else None],
        l.display_name.lower(),
    ))
    return WebLibrariesForAssetResponse(libraries=libs_out)
