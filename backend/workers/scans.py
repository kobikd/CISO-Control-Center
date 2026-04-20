from workers.celery_app import celery_app
import logging

logger = logging.getLogger(__name__)


@celery_app.task(bind=True, name="workers.scans.run_vuln_scan")
def run_vuln_scan(self, asset_id: int):
    """Stub: run OWASP/port/SSL vulnerability scan for an asset."""
    logger.info("run_vuln_scan called for asset_id=%s", asset_id)
    # Implementation added in Asset Scanning pillar spec


@celery_app.task(bind=True, name="workers.scans.run_sca_scan")
def run_sca_scan(self, asset_id: int):
    """Stub: run SCA library scan for an asset."""
    logger.info("run_sca_scan called for asset_id=%s", asset_id)
    # Implementation added in SCA pillar spec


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
