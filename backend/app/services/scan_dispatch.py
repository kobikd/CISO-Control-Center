from app.models.asset import Asset, ScanJob, ScanJobType


def dispatch_scan(scan_job: ScanJob, asset: Asset) -> None:
    """Hand a freshly-inserted ScanJob off to its Celery task.

    Lazy imports keep routes unit-testable without a broker.
    """
    if scan_job.type == ScanJobType.web_recon:
        from workers.web_recon import run_web_recon
        run_web_recon.delay(asset.id, scan_job.id)
    elif scan_job.type == ScanJobType.sca:
        from workers.scans import run_sca_scan
        run_sca_scan.delay(asset.id)
    else:
        raise ValueError(f"no dispatcher for {scan_job.type.value}")
