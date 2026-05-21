from celery import Celery
from celery.schedules import crontab
import os

REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")

celery_app = Celery(
    "ccc",
    broker=REDIS_URL,
    backend=REDIS_URL,
    include=["workers.scans", "workers.intel_tasks", "workers.web_recon"],
)

celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    task_routes={
        "workers.scans.*": {"queue": "scans"},
        "workers.intel_tasks.*": {"queue": "intel"},
        "workers.web_recon.*": {"queue": "recon"},
    },
    beat_schedule={
        "check-scan-schedule": {
            "task": "workers.scans.check_scan_schedule",
            "schedule": 300,  # every 5 minutes
        },
        "fetch-intel-feeds": {
            "task": "workers.intel_tasks.fetch_intel_feeds",
            "schedule": crontab(minute=0, hour="*/6"),
        },
        "run-daily-sca": {
            "task": "workers.scans.run_daily_sca",
            "schedule": crontab(minute=0, hour=2),
        },
        "purge-expired-sessions": {
            "task": "workers.intel_tasks.purge_expired_sessions",
            "schedule": crontab(minute=0),  # hourly
        },
    },
)

celery_app.conf.beat_schedule.update({
    "refresh-kev-every-6h": {
        "task": "workers.enrichment.refresh_kev_feed",
        "schedule": 6 * 60 * 60,
    },
    "refresh-eol-every-24h": {
        "task": "workers.enrichment.refresh_eol_data",
        "schedule": 24 * 60 * 60,
    },
})

celery_app.conf.beat_schedule.update({
    "refresh-web-recon-weekly": {
        "task": "workers.web_recon.refresh_all_domains",
        "schedule": crontab(minute=0, hour=3, day_of_week=1),  # Monday 03:00 UTC
    },
})

celery_app.conf.beat_schedule.update({
    "refresh-retire-js-daily": {
        "task": "workers.enrichment.refresh_retire_js_db",
        "schedule": crontab(minute=0, hour=4),  # 04:00 UTC daily
    },
})

import workers.enrichment  # noqa: F401
