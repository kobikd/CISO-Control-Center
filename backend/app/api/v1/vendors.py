from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, distinct

from app.database import get_db
from app.auth.middleware import get_current_user, require_admin
from app.models.vendor import Vendor, VendorCriticality, BreachStatus
from app.models.library import Library
from app.models.asset import Asset
from app.models.user import User
from app.schemas.vendor import VendorOut, VendorDetail, VendorPatch, PaginatedVendors

router = APIRouter(prefix="/vendors", tags=["vendors"])


@router.get("", response_model=PaginatedVendors)
async def list_vendors(
    page: int = 1, per_page: int = 50,
    tier: VendorCriticality | None = None,
    breach_status: BreachStatus | None = None,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    q = select(Vendor)
    if tier:
        q = q.where(Vendor.criticality == tier)
    if breach_status:
        q = q.where(Vendor.breach_status == breach_status)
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
