from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.database import get_db
from app.models.asset import Asset, ScanPageResult
from app.models.user import User
from app.models.web_library import WebLibrary, WebLibraryVulnerability, Severity
from app.auth.middleware import get_current_user
from app.scanning.library_metadata import lookup as lookup_library_metadata
from app.schemas.web_library import (
    WebLibraryListResponse, WebLibraryListItem, WebLibraryAssetSummary,
    WebLibraryOut, WebLibraryVulnOut, WebLibraryPageAppearanceOut,
)

router = APIRouter(prefix="/web-libraries", tags=["web-libraries"])

_VALID_SEVERITIES = {"low", "medium", "high", "critical"}


@router.get("", response_model=WebLibraryListResponse)
async def list_web_libraries(
    vulnerable: bool | None = Query(default=None),
    library_name: str | None = Query(default=None),
    severity: str | None = Query(default=None, description="csv of severities"),
    asset_id: int | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    page_size = min(page_size, 200)

    q = select(WebLibrary).join(Asset, Asset.id == WebLibrary.asset_id)
    count_q = select(func.count(WebLibrary.id)).join(Asset, Asset.id == WebLibrary.asset_id)

    if vulnerable is not None:
        q = q.where(WebLibrary.is_vulnerable.is_(vulnerable))
        count_q = count_q.where(WebLibrary.is_vulnerable.is_(vulnerable))
    if library_name:
        q = q.where(WebLibrary.library_name.ilike(f"%{library_name.lower()}%"))
        count_q = count_q.where(WebLibrary.library_name.ilike(f"%{library_name.lower()}%"))
    if asset_id is not None:
        q = q.where(WebLibrary.asset_id == asset_id)
        count_q = count_q.where(WebLibrary.asset_id == asset_id)
    if severity:
        sev_list = [s.strip().lower() for s in severity.split(",") if s.strip().lower() in _VALID_SEVERITIES]
        if sev_list:
            sev_enums = [Severity(s) for s in sev_list]
            q = q.where(WebLibrary.severity_max.in_(sev_enums))
            count_q = count_q.where(WebLibrary.severity_max.in_(sev_enums))

    q = q.order_by(WebLibrary.last_seen_at.desc())
    q = q.offset((page - 1) * page_size).limit(page_size)

    rows = (await db.execute(q.options(selectinload(WebLibrary.vulnerabilities)))).scalars().all()
    total = (await db.execute(count_q)).scalar_one()

    # Hydrate asset summary
    asset_ids = {r.asset_id for r in rows}
    assets_by_id = {}
    if asset_ids:
        a_rows = (await db.execute(select(Asset).where(Asset.id.in_(asset_ids)))).scalars().all()
        assets_by_id = {a.id: a for a in a_rows}

    items: list[WebLibraryListItem] = []
    for r in rows:
        display_name, _repo, _hp = lookup_library_metadata(r.library_name)
        a = assets_by_id.get(r.asset_id)
        items.append(WebLibraryListItem(
            id=r.id,
            asset=WebLibraryAssetSummary(
                id=a.id if a else r.asset_id,
                name=a.name if a else "(unknown)",
                url=a.url if a else None,
            ),
            library_name=r.library_name,
            display_name=display_name,
            version=r.version,
            is_vulnerable=r.is_vulnerable,
            severity_max=r.severity_max.value if r.severity_max else None,
            vulnerability_count=len(r.vulnerabilities),
            is_self_hosted=r.is_self_hosted,
            has_sri=r.has_sri,
            last_seen_at=r.last_seen_at,
        ))
    return WebLibraryListResponse(items=items, total=total, page=page, page_size=page_size)


@router.get("/{web_library_id}", response_model=WebLibraryOut)
async def get_web_library(
    web_library_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    lib = (await db.execute(
        select(WebLibrary)
        .where(WebLibrary.id == web_library_id)
        .options(
            selectinload(WebLibrary.vulnerabilities),
            selectinload(WebLibrary.page_appearances),
        )
    )).scalar_one_or_none()
    if not lib:
        raise HTTPException(status_code=404, detail="Web library not found")

    page_ids = {ap.scan_page_result_id for ap in lib.page_appearances}
    url_by_page_id: dict[int, str] = {}
    if page_ids:
        page_rows = (await db.execute(
            select(ScanPageResult.id, ScanPageResult.url).where(ScanPageResult.id.in_(page_ids))
        )).all()
        url_by_page_id = {pid: url for pid, url in page_rows}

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
