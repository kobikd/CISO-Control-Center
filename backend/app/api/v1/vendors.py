from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, Response, status as http_status
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, distinct, update

from app.database import get_db
from app.auth.middleware import get_current_user, require_admin
from app.models.vendor import Vendor, VendorCriticality, BreachStatus
from app.models.library import Library
from app.models.asset import Asset
from app.models.detection import VendorDetection, DetectionSignalType
from app.models.user import User
from app.schemas.vendor import VendorOut, VendorDetail, VendorPatch, PaginatedVendors, VendorCreate

router = APIRouter(prefix="/vendors", tags=["vendors"])


@router.get("", response_model=PaginatedVendors)
async def list_vendors(
    page: int = 1, per_page: int = 200,
    tier: VendorCriticality | None = None,
    breach_status: BreachStatus | None = None,
    domain: str | None = None,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    q = select(Vendor)
    if tier:
        q = q.where(Vendor.criticality == tier)
    if breach_status:
        q = q.where(Vendor.breach_status == breach_status)
    if domain:
        # Only vendors detected on assets whose URL/name contains the domain string
        domain_pat = f"%{domain}%"
        q = q.where(
            Vendor.id.in_(
                select(VendorDetection.vendor_id)
                .join(Asset, Asset.id == VendorDetection.asset_id)
                .where(
                    Asset.deleted_at.is_(None),
                    (Asset.url.ilike(domain_pat) | Asset.name.ilike(domain_pat)),
                )
            )
        )
    total = (await db.execute(select(func.count()).select_from(q.subquery()))).scalar_one()
    result = await db.execute(q.offset((page - 1) * per_page).limit(per_page))
    return PaginatedVendors(
        data=list(result.scalars().all()),
        total=total, page=page, per_page=per_page,
    )


@router.get("/{vendor_id}", response_model=VendorDetail)
async def get_vendor(
    vendor_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    v = await db.get(Vendor, vendor_id)
    if not v:
        raise HTTPException(status_code=404, detail="Vendor not found")

    assets = (await db.execute(
        select(func.count(distinct(Library.asset_id))).where(Library.vendor_id == vendor_id)
    )).scalar_one()
    teams = (await db.execute(
        select(func.count(distinct(Asset.team_id)))
        .join(Library, Library.asset_id == Asset.id)
        .where(Library.vendor_id == vendor_id, Asset.team_id.is_not(None))
    )).scalar_one()
    kev = (await db.execute(
        select(func.count()).select_from(Library)
        .where(Library.vendor_id == vendor_id, Library.is_actively_exploited.is_(True))
    )).scalar_one()

    return VendorDetail(
        **VendorOut.model_validate(v).model_dump(),
        blast_radius_assets=int(assets),
        blast_radius_teams=int(teams),
        kev_matches=int(kev),
    )


class DetectedSignal(BaseModel):
    signal_type: str
    signal_value: str
    first_seen_at: datetime
    last_seen_at: datetime


class DetectedAsset(BaseModel):
    asset_id: int
    asset_name: str
    asset_url: str | None
    asset_type: str
    signals: list[DetectedSignal]
    last_seen_at: datetime


@router.get("/{vendor_id}/detected-assets", response_model=list[DetectedAsset])
async def vendor_detected_assets(
    vendor_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    v = await db.get(Vendor, vendor_id)
    if not v:
        raise HTTPException(status_code=404, detail="Vendor not found")

    rows = (await db.execute(
        select(VendorDetection, Asset)
        .join(Asset, Asset.id == VendorDetection.asset_id)
        .where(VendorDetection.vendor_id == vendor_id, Asset.deleted_at.is_(None))
        .order_by(VendorDetection.last_seen_at.desc())
    )).all()

    by_asset: dict[int, DetectedAsset] = {}
    for det, asset in rows:
        if asset.id not in by_asset:
            by_asset[asset.id] = DetectedAsset(
                asset_id=asset.id,
                asset_name=asset.name,
                asset_url=asset.url,
                asset_type=asset.type.value,
                signals=[],
                last_seen_at=det.last_seen_at,
            )
        entry = by_asset[asset.id]
        entry.signals.append(DetectedSignal(
            signal_type=det.signal_type.value,
            signal_value=det.signal_value,
            first_seen_at=det.first_seen_at,
            last_seen_at=det.last_seen_at,
        ))
        if det.last_seen_at > entry.last_seen_at:
            by_asset[asset.id] = entry.model_copy(update={"last_seen_at": det.last_seen_at})

    return sorted(by_asset.values(), key=lambda x: x.last_seen_at, reverse=True)


@router.patch("/{vendor_id}", response_model=VendorOut)
async def patch_vendor(
    vendor_id: int,
    patch: VendorPatch,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_admin),
):
    v = await db.get(Vendor, vendor_id)
    if not v:
        raise HTTPException(status_code=404, detail="Vendor not found")
    for k, val in patch.model_dump(exclude_unset=True).items():
        setattr(v, k, val)
    await db.commit()
    await db.refresh(v)
    return v


@router.post("", response_model=VendorOut, status_code=http_status.HTTP_201_CREATED)
async def create_vendor(
    body: VendorCreate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_admin),
):
    v = Vendor(
        name=body.name, slug=body.slug, website=body.website,
        criticality=body.criticality,
    )
    db.add(v)
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        raise HTTPException(status_code=409, detail="vendor name or slug already exists")
    await db.refresh(v)
    return v


@router.delete("/{vendor_id}")
async def delete_vendor(
    vendor_id: int,
    force: bool = False,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_admin),
):
    v = await db.get(Vendor, vendor_id)
    if not v:
        raise HTTPException(status_code=404, detail="Vendor not found")

    libs = (await db.execute(
        select(func.count()).select_from(Library).where(Library.vendor_id == vendor_id)
    )).scalar_one()
    detections = (await db.execute(
        select(func.count()).select_from(VendorDetection).where(VendorDetection.vendor_id == vendor_id)
    )).scalar_one()

    if (libs or detections) and not force:
        return JSONResponse(
            status_code=409,
            content={
                "detail": "vendor has references",
                "blast_radius": {"libraries": int(libs), "detections": int(detections)},
            },
        )

    if force:
        await db.execute(
            update(Library).where(Library.vendor_id == vendor_id).values(vendor_id=None)
        )
        # VendorDetection rows cascade-delete via FK ON DELETE CASCADE

    await db.delete(v)
    await db.commit()
    return Response(status_code=204)
