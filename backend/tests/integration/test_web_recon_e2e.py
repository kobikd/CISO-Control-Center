import pytest
import httpx
from datetime import datetime
from sqlalchemy import select
from app.models.detection import VendorDetection
from app.models.vendor import Vendor
from app.models.asset import Asset, AssetType, AssetStatus, ScanJob, ScanJobType, ScanJobStatus
from app.scanning.web_recon import run_web_recon_async


def _mock_handler(req: httpx.Request) -> httpx.Response:
    return httpx.Response(
        200,
        headers=[
            ("server", "cloudflare-nginx"),
            ("cf-ray", "8a1f3c"),
            ("set-cookie", "__stripe_mid=abc; Path=/"),
        ],
        content=b'<html><head><script src="https://js.stripe.com/v3"></script></head></html>',
    )


@pytest.mark.asyncio
async def test_run_web_recon_end_to_end(mysql_db):
    db = mysql_db
    a = Asset(name="x", url="http://x.local/", type=AssetType.domain,
              status=AssetStatus.active, scan_interval_hours=24)
    db.add(a)
    await db.commit()
    job = ScanJob(asset_id=a.id, type=ScanJobType.web_recon,
                  status=ScanJobStatus.pending, started_at=datetime.utcnow())
    db.add(job)
    await db.commit()

    transport = httpx.MockTransport(_mock_handler)
    async with httpx.AsyncClient(transport=transport) as http:
        await run_web_recon_async(db, http, asset_id=a.id, scan_job_id=job.id)

    refreshed_job = (await db.execute(select(ScanJob).where(ScanJob.id == job.id))).scalar_one()
    assert refreshed_job.status == ScanJobStatus.done

    vendor_slugs = {v.slug for v in (await db.execute(select(Vendor))).scalars().all()}
    assert {"cloudflare", "stripe"}.issubset(vendor_slugs)

    detections = (await db.execute(select(VendorDetection))).scalars().all()
    signal_types = {d.signal_type.value for d in detections}
    assert "header" in signal_types
    assert "script_src" in signal_types
    assert "cookie" in signal_types


@pytest.mark.asyncio
async def test_run_web_recon_skips_non_domain(mysql_db):
    db = mysql_db
    a = Asset(name="ip", ip_range="10.0.0.0/24", type=AssetType.cidr,
              status=AssetStatus.active, scan_interval_hours=24)
    db.add(a)
    await db.commit()
    job = ScanJob(asset_id=a.id, type=ScanJobType.web_recon,
                  status=ScanJobStatus.pending, started_at=datetime.utcnow())
    db.add(job)
    await db.commit()

    transport = httpx.MockTransport(lambda r: httpx.Response(200))
    async with httpx.AsyncClient(transport=transport) as http:
        await run_web_recon_async(db, http, asset_id=a.id, scan_job_id=job.id)

    refreshed = (await db.execute(select(ScanJob).where(ScanJob.id == job.id))).scalar_one()
    assert refreshed.status == ScanJobStatus.done
    assert "skipped" in (refreshed.error_message or "")
