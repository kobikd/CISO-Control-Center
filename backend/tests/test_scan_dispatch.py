from unittest.mock import patch
from app.services.scan_dispatch import dispatch_scan
from app.models.asset import Asset, AssetType, AssetStatus, ScanJob, ScanJobType, ScanJobStatus


def _asset() -> Asset:
    return Asset(
        id=1, name="x", url="https://x.local",
        type=AssetType.domain, status=AssetStatus.active, scan_interval_hours=24,
    )


def test_dispatch_web_recon_calls_celery_task():
    job = ScanJob(id=42, asset_id=1, type=ScanJobType.web_recon, status=ScanJobStatus.pending)
    with patch("workers.web_recon.run_web_recon.delay") as delayed:
        dispatch_scan(job, _asset())
    delayed.assert_called_once_with(1, 42)


def test_dispatch_sca_calls_celery_task():
    job = ScanJob(id=43, asset_id=1, type=ScanJobType.sca, status=ScanJobStatus.pending)
    with patch("workers.scans.run_sca_scan.delay") as delayed:
        dispatch_scan(job, _asset())
    delayed.assert_called_once_with(1)


def test_dispatch_unknown_type_raises():
    import pytest
    job = ScanJob(id=44, asset_id=1, type=ScanJobType.ssl_check, status=ScanJobStatus.pending)
    with pytest.raises(ValueError, match="ssl_check"):
        dispatch_scan(job, _asset())
