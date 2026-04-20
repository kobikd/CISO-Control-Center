from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from app.database import get_db
from app.auth.middleware import get_current_user
from app.models.library import Library
from app.models.user import User
from app.schemas.library import LibraryOut, PaginatedLibraries

router = APIRouter(prefix="/libraries", tags=["libraries"])


@router.get("", response_model=PaginatedLibraries)
async def list_libraries(
    page: int = 1,
    per_page: int = 25,
    asset_id: int | None = None,
    is_outdated: bool | None = None,
    has_vulnerability: bool | None = None,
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
    total = (await db.execute(select(func.count()).select_from(q.subquery()))).scalar_one()
    result = await db.execute(q.offset((page - 1) * per_page).limit(per_page))
    return PaginatedLibraries(data=list(result.scalars().all()), total=total, page=page, per_page=per_page)


@router.get("/{library_id}", response_model=LibraryOut)
async def get_library(
    library_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    result = await db.execute(select(Library).where(Library.id == library_id))
    lib = result.scalar_one_or_none()
    if not lib:
        raise HTTPException(status_code=404, detail="Library not found")
    return lib
