from __future__ import annotations
import asyncio
import logging
from datetime import datetime
from urllib.parse import urlsplit

import httpx
from sqlalchemy import select

from workers.celery_app import celery_app
from app.database import AsyncSessionLocal, engine
from app.models.asset import Asset, AssetType, AssetStatus, ScanJob, ScanJobType, ScanJobStatus
from app.scanning.web_recon import run_web_recon_async, discover_all_subdomains

logger = logging.getLogger(__name__)


@celery_app.task(bind=True, name="workers.web_recon.run_web_recon")
def run_web_recon(self, asset_id: int, scan_job_id: int, run_discovery: bool = True):
    if run_discovery:
        discover_subdomains.delay(asset_id)

    async def _runner():
        await engine.dispose()
        async with AsyncSessionLocal() as db:
            async with httpx.AsyncClient() as http:
                await run_web_recon_async(db, http, asset_id=asset_id, scan_job_id=scan_job_id)

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        loop.run_until_complete(_runner())
    finally:
        loop.close()
        asyncio.set_event_loop(None)


@celery_app.task(bind=True, name="workers.web_recon.discover_subdomains")
def discover_subdomains(self, asset_id: int):
    """Query CT logs for subdomains of a domain asset, create new Asset records, and enqueue scans."""
    async def _run():
        await engine.dispose()
        async with AsyncSessionLocal() as db:
            asset = await db.get(Asset, asset_id)
            if asset is None or asset.type != AssetType.domain or not asset.url:
                return 0

            async with httpx.AsyncClient() as http:
                sub_urls = await discover_all_subdomains(http, asset.url)

            count = 0
            for sub_url in sub_urls:
                existing = (await db.execute(
                    select(Asset).where(
                        Asset.url == sub_url,
                        Asset.deleted_at.is_(None),
                    )
                )).scalar_one_or_none()
                if existing:
                    continue

                sub_name = urlsplit(sub_url).hostname or sub_url
                sub_asset = Asset(
                    name=sub_name,
                    url=sub_url,
                    type=AssetType.domain,
                    status=AssetStatus.active,
                )
                db.add(sub_asset)
                await db.flush()

                job = ScanJob(
                    asset_id=sub_asset.id,
                    type=ScanJobType.web_recon,
                    status=ScanJobStatus.pending,
                )
                db.add(job)
                await db.flush()
                await db.commit()
                await db.refresh(job)
                await db.refresh(sub_asset)

                run_web_recon.delay(sub_asset.id, job.id, run_discovery=False)
                count += 1
                logger.info("ct_subdomain_found url=%s new_asset_id=%s", sub_url, sub_asset.id)

            return count

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        n = loop.run_until_complete(_run())
        logger.info("discover_subdomains asset_id=%s new_subdomains=%s", asset_id, n)
    finally:
        loop.close()
        asyncio.set_event_loop(None)


@celery_app.task(name="workers.web_recon.refresh_all_domains")
def refresh_all_domains():
    """Enqueue run_web_recon for every active domain asset."""
    async def _enumerate():
        await engine.dispose()
        async with AsyncSessionLocal() as db:
            assets = (await db.execute(
                select(Asset).where(
                    Asset.type == AssetType.domain,
                    Asset.deleted_at.is_(None),
                )
            )).scalars().all()
            for a in assets:
                job = ScanJob(
                    asset_id=a.id, type=ScanJobType.web_recon,
                    status=ScanJobStatus.pending, started_at=datetime.utcnow(),
                )
                db.add(job)
                await db.commit()
                await db.refresh(job)
                run_web_recon.delay(a.id, job.id)
            return len(assets)

    n = asyncio.run(_enumerate())
    logger.info("refresh_all_domains: enqueued %s domain scans", n)
