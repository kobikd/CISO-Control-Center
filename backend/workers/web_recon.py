from __future__ import annotations
import asyncio
import logging
from datetime import datetime

import httpx
from sqlalchemy import select

from workers.celery_app import celery_app
from app.database import AsyncSessionLocal
from app.models.asset import Asset, AssetType, ScanJob, ScanJobType, ScanJobStatus
from app.scanning.web_recon import run_web_recon_async

logger = logging.getLogger(__name__)


@celery_app.task(bind=True, name="workers.web_recon.run_web_recon")
def run_web_recon(self, asset_id: int, scan_job_id: int):
    async def _runner():
        async with AsyncSessionLocal() as db:
            async with httpx.AsyncClient() as http:
                await run_web_recon_async(db, http, asset_id=asset_id, scan_job_id=scan_job_id)

    asyncio.run(_runner())


@celery_app.task(name="workers.web_recon.refresh_all_domains")
def refresh_all_domains():
    """Enqueue run_web_recon for every active domain asset."""
    async def _enumerate():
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
