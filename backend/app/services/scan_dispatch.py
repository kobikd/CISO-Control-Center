import logging

from app.models.asset import Asset, ScanJob, ScanJobType

logger = logging.getLogger(__name__)


def dispatch_scan(scan_job: ScanJob, asset: Asset) -> None:
    """Hand a freshly-inserted ScanJob off to its Celery task.

    Lazy imports keep routes unit-testable without a broker.
    """
    logger.info("dispatch_scan job_id=%s type=%s asset_id=%s", scan_job.id, scan_job.type.value, asset.id)
    if scan_job.type == ScanJobType.web_recon:
        from workers.web_recon import run_web_recon
        result = run_web_recon.delay(asset.id, scan_job.id)
        logger.info("dispatched web_recon task_id=%s", result.id)
    elif scan_job.type == ScanJobType.sca:
        from workers.scans import run_sca_scan
        result = run_sca_scan.delay(asset.id)
        logger.info("dispatched sca task_id=%s", result.id)
    else:
        raise ValueError(f"no dispatcher for {scan_job.type.value}")
