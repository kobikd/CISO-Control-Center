from workers.celery_app import celery_app
import logging

logger = logging.getLogger(__name__)


@celery_app.task(name="workers.intel_tasks.fetch_intel_feeds")
def fetch_intel_feeds():
    """Stub: iterate registered source adapters and ingest new alerts."""
    logger.info("fetch_intel_feeds: polling all source adapters")
    # Implementation added in Intel Hub pillar spec


@celery_app.task(name="workers.intel_tasks.send_notifications")
def send_notifications(vuln_id: int):
    """Stub: send webhook notification for a critical vulnerability."""
    logger.info("send_notifications called for vuln_id=%s", vuln_id)
    # Implementation added in Notifications pillar spec


@celery_app.task(name="workers.intel_tasks.purge_expired_sessions")
def purge_expired_sessions():
    """Delete sessions where expires_at < NOW()."""
    logger.info("purge_expired_sessions: cleaning up expired sessions")
    # Implementation added here — straightforward DB delete
