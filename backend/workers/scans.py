from __future__ import annotations
import asyncio
import logging
from datetime import datetime

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession
import redis.asyncio as aioredis

from workers.celery_app import celery_app
from app.database import AsyncSessionLocal, engine
from app.config import get_settings
from app.models.asset import Asset, ScanJob, ScanJobType, ScanJobStatus
from app.models.library import Library, LicenseType, Ecosystem
from app.models.vendor import Vendor
from app.scanning import sbom_tool, vendor_resolver, license_normalizer, kev_cache, eol_cache
from app.scanning.exact_map_loader import load_exact_map

logger = logging.getLogger(__name__)


@celery_app.task(bind=True, name="workers.scans.run_vuln_scan")
def run_vuln_scan(self, asset_id: int):
    """Stub: run OWASP/port/SSL vulnerability scan for an asset."""
    logger.info("run_vuln_scan called for asset_id=%s", asset_id)
    # Implementation added in Asset Scanning pillar spec


async def _upsert_library(
    db: AsyncSession, asset_id: int, pkg, vendor_id: int | None,
    license_type: LicenseType, is_actively_exploited: bool, is_eol: bool,
) -> Library:
    existing = (await db.execute(
        select(Library).where(
            Library.asset_id == asset_id,
            Library.name == pkg.name,
            Library.ecosystem == Ecosystem(pkg.ecosystem),
            Library.current_version == pkg.version,
        )
    )).scalar_one_or_none()
    if existing:
        existing.vendor_id = vendor_id
        existing.license_type = license_type
        existing.is_actively_exploited = is_actively_exploited
        existing.is_eol = is_eol
        existing.last_checked_at = datetime.utcnow()
        return existing
    lib = Library(
        asset_id=asset_id, name=pkg.name, ecosystem=Ecosystem(pkg.ecosystem),
        current_version=pkg.version, license_type=license_type,
        vendor_id=vendor_id, is_actively_exploited=is_actively_exploited, is_eol=is_eol,
        last_checked_at=datetime.utcnow(),
    )
    db.add(lib)
    await db.flush()
    return lib


async def run_sca_scan_async(db: AsyncSession, redis: aioredis.Redis, asset_id: int) -> None:
    await load_exact_map(db)
    asset = await db.get(Asset, asset_id)
    if asset is None:
        raise ValueError(f"asset {asset_id} not found")

    job = ScanJob(asset_id=asset_id, type=ScanJobType.sca,
                  status=ScanJobStatus.running, started_at=datetime.utcnow())
    db.add(job)
    await db.commit()

    try:
        sbom = sbom_tool.generate(asset.url or asset.ip_range or asset.name)

        vendor_rows = (await db.execute(select(Vendor.id, Vendor.slug))).all()
        slug_to_id = {s: i for (i, s) in vendor_rows}
        vendor_slugs = set(slug_to_id.keys())

        # Pass 1 — upsert libraries.
        lib_by_key: dict[tuple[str, str], int] = {}
        for pkg in sbom.packages:
            slug = vendor_resolver.resolve_vendor(pkg, vendor_slugs)
            row = await _upsert_library(
                db, asset_id, pkg,
                vendor_id=slug_to_id.get(slug) if slug else None,
                license_type=license_normalizer.to_enum(pkg.licenses),
                is_actively_exploited=await kev_cache.contains(redis, pkg.cpe, pkg.purl),
                is_eol=await eol_cache.is_eol(redis, pkg.ecosystem, pkg.name, pkg.version),
            )
            lib_by_key[(pkg.name, pkg.version)] = row.id

        # Pass 2 — wire transitive edges.
        for e in sbom.edges:
            child_id = lib_by_key.get(e.child)
            parent_id = lib_by_key.get(e.parent)
            if child_id and parent_id:
                await db.execute(
                    update(Library).where(Library.id == child_id)
                    .values(parent_library_id=parent_id, depth=e.depth)
                )

        asset.last_scan_at = datetime.utcnow()
        job.status = ScanJobStatus.done
        job.completed_at = datetime.utcnow()
        await db.commit()
    except Exception as e:
        job.status = ScanJobStatus.failed
        job.error_message = str(e)
        job.completed_at = datetime.utcnow()
        await db.commit()
        raise


@celery_app.task(bind=True, name="workers.scans.run_sca_scan")
def run_sca_scan(self, asset_id: int):
    """Sync Celery entrypoint — delegates to the async implementation."""
    async def _runner():
        await engine.dispose()
        async with AsyncSessionLocal() as db:
            redis = aioredis.from_url(get_settings().redis_url, decode_responses=True)
            try:
                await run_sca_scan_async(db, redis, asset_id)
            finally:
                await redis.aclose()

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        loop.run_until_complete(_runner())
    finally:
        loop.close()
        asyncio.set_event_loop(None)


@celery_app.task(bind=True, name="workers.scans.run_ssl_check")
def run_ssl_check(self, asset_id: int):
    """Stub: check SSL certificate validity for an asset."""
    logger.info("run_ssl_check called for asset_id=%s", asset_id)
    # Implementation added in Asset Scanning pillar spec


@celery_app.task(name="workers.scans.check_scan_schedule")
def check_scan_schedule():
    """Query assets where next_scan_at <= NOW() and enqueue run_vuln_scan."""
    logger.info("check_scan_schedule: checking for due assets")
    # Implementation added in Asset Scanning pillar spec


@celery_app.task(name="workers.scans.run_daily_sca")
def run_daily_sca():
    """Enqueue run_sca_scan for all active assets."""
    logger.info("run_daily_sca: enqueueing SCA for all active assets")
    # Implementation added in SCA pillar spec
