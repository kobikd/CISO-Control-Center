from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, distinct, case
from app.database import get_db
from app.auth.middleware import get_current_user
from app.models.asset import Asset, ScanJob
from app.models.vulnerability import Vulnerability, VulnSeverity, VulnStatus
from app.models.user import User
from app.models.vendor import Vendor, BreachStatus, VendorCriticality
from app.models.library import Library, LicenseType
from app.models.detection import VendorDetection
from app.models.team import Team
from app.schemas.dashboard import (
    SupplyChainDashboard, IncidentBannerPayload, TierStats, VendorRow, MatrixCell,
)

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


@router.get("/supply-chain", response_model=SupplyChainDashboard)
async def supply_chain(
    domain: str | None = None,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    # ---------- incident banner ----------
    incident_vendor = (await db.execute(
        select(Vendor).where(Vendor.breach_status == BreachStatus.active_incident)
        .limit(1)
    )).scalar_one_or_none()

    incident_payload = None
    if incident_vendor:
        asset_count = (await db.execute(
            select(func.count(distinct(Library.asset_id)))
            .where(Library.vendor_id == incident_vendor.id)
        )).scalar_one()
        team_count = (await db.execute(
            select(func.count(distinct(Asset.team_id)))
            .join(Library, Library.asset_id == Asset.id)
            .where(Library.vendor_id == incident_vendor.id, Asset.team_id.is_not(None))
        )).scalar_one()

        # Owning team = team that owns any asset using this vendor (first one we find).
        owning_team = (await db.execute(
            select(Team).join(Asset, Asset.team_id == Team.id)
            .join(Library, Library.asset_id == Asset.id)
            .where(Library.vendor_id == incident_vendor.id).limit(1)
        )).scalar_one_or_none()

        incident_payload = IncidentBannerPayload(
            vendor_slug=incident_vendor.slug,
            vendor_name=incident_vendor.name,
            title=incident_vendor.breach_notes,
            blast_radius_assets=int(asset_count),
            blast_radius_teams=int(team_count),
            disclosed_at=incident_vendor.breach_disclosed_at,
            owning_team_name=owning_team.name if owning_team else None,
            owning_team_slack=owning_team.slack_channel if owning_team else None,
        )

    # ---------- tier stats ----------
    tier_1 = (await db.execute(
        select(func.count()).where(Vendor.criticality == VendorCriticality.tier_1)
    )).scalar_one()
    active_breaches = (await db.execute(
        select(func.count()).where(Vendor.breach_status == BreachStatus.active_incident)
    )).scalar_one()
    kev_matches = (await db.execute(
        select(func.count()).where(Library.is_actively_exploited.is_(True))
    )).scalar_one()
    unowned = (await db.execute(
        select(func.count()).where(Library.vendor_id.is_(None))
    )).scalar_one()
    stats = TierStats(
        tier_1_vendors=int(tier_1),
        active_breaches=int(active_breaches),
        kev_matches=int(kev_matches),
        unowned_libraries=int(unowned),
    )

    # ---------- vendor rows + matrix cells ----------
    vendor_rows: list[VendorRow] = []
    matrix_cells: list[MatrixCell] = []

    order_case = case(
        (Vendor.breach_status == BreachStatus.active_incident, 0),
        (Vendor.breach_status == BreachStatus.disclosed, 1),
        else_=2,
    )
    vq = select(Vendor).order_by(order_case)
    if domain:
        pat = f"%{domain}%"
        vq = vq.where(
            Vendor.id.in_(
                select(VendorDetection.vendor_id)
                .join(Asset, Asset.id == VendorDetection.asset_id)
                .where(
                    Asset.deleted_at.is_(None),
                    (Asset.url.ilike(pat) | Asset.name.ilike(pat)),
                )
            )
        )
    vendors = (await db.execute(vq)).scalars().all()

    for v in vendors:
        a = (await db.execute(
            select(func.count(distinct(Library.asset_id))).where(Library.vendor_id == v.id)
        )).scalar_one()
        d = (await db.execute(
            select(func.count(distinct(VendorDetection.asset_id)))
            .where(VendorDetection.vendor_id == v.id)
        )).scalar_one()
        t = (await db.execute(
            select(func.count(distinct(Asset.team_id)))
            .join(Library, Library.asset_id == Asset.id)
            .where(Library.vendor_id == v.id, Asset.team_id.is_not(None))
        )).scalar_one()
        k = (await db.execute(
            select(func.count()).where(
                Library.vendor_id == v.id, Library.is_actively_exploited.is_(True),
            )
        )).scalar_one()
        has_eol = bool((await db.execute(
            select(func.count()).where(Library.vendor_id == v.id, Library.is_eol.is_(True))
        )).scalar_one())
        has_gpl = bool((await db.execute(
            select(func.count()).where(
                Library.vendor_id == v.id,
                Library.license_type.in_([LicenseType.gpl_2, LicenseType.gpl_3, LicenseType.agpl]),
            )
        )).scalar_one())

        vendor_rows.append(VendorRow(
            id=v.id, name=v.name, slug=v.slug,
            tier=v.criticality.value, breach_status=v.breach_status.value,
            blast_radius_assets=int(a), detected_assets=int(d), teams=int(t), kev_count=int(k),
        ))
        matrix_cells.append(MatrixCell(
            vendor_id=v.id, vendor_name=v.name, tier=v.criticality.value,
            has_breach=(v.breach_status != BreachStatus.none),
            kev_count=int(k), has_eol=has_eol, has_gpl=has_gpl,
            assets=int(a), teams=int(t),
        ))

    return SupplyChainDashboard(
        active_incident=incident_payload,
        tier_stats=stats,
        vendors=vendor_rows,
        matrix=matrix_cells,
    )
