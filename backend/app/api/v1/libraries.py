from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, update, func

from app.database import get_db
from app.auth.middleware import get_current_user, require_admin
from app.models.library import Library
from app.models.vendor import Vendor, VendorPackageMapping
from app.models.user import User
from app.schemas.library import LibraryOut, PaginatedLibraries, MapVendorRequest

router = APIRouter(prefix="/libraries", tags=["libraries"])


@router.get("", response_model=PaginatedLibraries)
async def list_libraries(
    page: int = 1,
    per_page: int = 25,
    asset_id: int | None = None,
    is_outdated: bool | None = None,
    has_vulnerability: bool | None = None,
    unmapped: bool | None = None,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    q = select(Library)
    if asset_id:
        q = q.where(Library.asset_id == asset_id)
    if is_outdated is not None:
        q = q.where(Library.is_outdated == is_outdated)
    if has_vulnerability is not None:
        q = q.where(Library.has_vulnerability == has_vulnerability)
    if unmapped:
        q = q.where(Library.vendor_id.is_(None))
    total = (await db.execute(select(func.count()).select_from(q.subquery()))).scalar_one()
    result = await db.execute(q.offset((page - 1) * per_page).limit(per_page))
    return PaginatedLibraries(
        data=list(result.scalars().all()), total=total, page=page, per_page=per_page,
    )


@router.get("/{library_id}", response_model=LibraryOut)
async def get_library(
    library_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    lib = await db.get(Library, library_id)
    if not lib:
        raise HTTPException(status_code=404, detail="Library not found")
    return lib


@router.post("/{library_id}/map-vendor", response_model=LibraryOut)
async def map_vendor(
    library_id: int,
    req: MapVendorRequest,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_admin),
):
    lib = await db.get(Library, library_id)
    if not lib:
        raise HTTPException(status_code=404, detail="Library not found")
    vendor = await db.get(Vendor, req.vendor_id)
    if not vendor:
        raise HTTPException(status_code=400, detail="Vendor not found")

    # Update this library.
    lib.vendor_id = vendor.id

    # Upsert VendorPackageMapping so future scans auto-resolve.
    existing = (await db.execute(
        select(VendorPackageMapping).where(
            VendorPackageMapping.ecosystem == lib.ecosystem.value,
            VendorPackageMapping.package_name == lib.name,
        )
    )).scalar_one_or_none()
    if existing:
        existing.vendor_id = vendor.id
    else:
        db.add(VendorPackageMapping(
            ecosystem=lib.ecosystem.value,
            package_name=lib.name,
            vendor_id=vendor.id,
            created_by_user_id=user.id,
        ))

    # Backfill all libraries with same (ecosystem, name) that had no vendor.
    await db.execute(
        update(Library).where(
            Library.ecosystem == lib.ecosystem,
            Library.name == lib.name,
            Library.vendor_id.is_(None),
        ).values(vendor_id=vendor.id)
    )

    await db.commit()
    await db.refresh(lib)
    return lib
