import json
import os
import pytest
from datetime import datetime
from sqlalchemy import select

from app.models.asset import Asset, AssetType, AssetStatus, ScanJob, ScanJobType, ScanJobStatus, ScanPageResult
from app.models.web_library import WebLibrary, WebLibraryVulnerability, WebLibraryPageAppearance, Severity
from app.scanning.web_libraries import WebLibraryMatch, persist_web_libraries

_FALLBACK = json.load(open(
    os.path.join(os.path.dirname(__file__), "..", "app", "scanning", "retire_js_fallback.json")
))


async def _make_asset_and_page(db):
    asset = Asset(name="example.com", url="https://example.com",
                  type=AssetType.domain, status=AssetStatus.active)
    db.add(asset)
    await db.commit()
    await db.refresh(asset)
    job = ScanJob(asset_id=asset.id, type=ScanJobType.web_recon, status=ScanJobStatus.running)
    db.add(job)
    await db.commit()
    await db.refresh(job)
    page = ScanPageResult(
        scan_job_id=job.id, url="https://example.com/",
        http_status=200, detections_count=0,
        screenshot_path=None, error=None, scanned_at=datetime.utcnow(),
    )
    db.add(page)
    await db.commit()
    await db.refresh(page)
    return asset, page


@pytest.mark.asyncio
async def test_first_scan_inserts_library_vuln_and_appearance(db):
    asset, page = await _make_asset_and_page(db)
    m = WebLibraryMatch(library_name="jquery", version="1.7.0",
                        source_url="https://code.jquery.com/jquery-1.7.0.min.js",
                        has_sri=False, is_self_hosted=False)
    await persist_web_libraries(db, asset.id, [(page.id, [m])], _FALLBACK)

    libs = (await db.execute(select(WebLibrary))).scalars().all()
    assert len(libs) == 1
    lib = libs[0]
    assert lib.library_name == "jquery"
    assert lib.version == "1.7.0"
    assert lib.is_vulnerable is True
    assert lib.severity_max == Severity.medium
    assert lib.first_seen_at == lib.last_seen_at

    vulns = (await db.execute(select(WebLibraryVulnerability))).scalars().all()
    assert len(vulns) >= 1

    appearances = (await db.execute(select(WebLibraryPageAppearance))).scalars().all()
    assert len(appearances) == 1
    assert appearances[0].scan_page_result_id == page.id


@pytest.mark.asyncio
async def test_rescan_with_same_match_advances_last_seen_only(db):
    asset, page = await _make_asset_and_page(db)
    m = WebLibraryMatch(library_name="jquery", version="3.6.0",
                        source_url="https://code.jquery.com/jquery-3.6.0.min.js",
                        has_sri=False, is_self_hosted=False)
    await persist_web_libraries(db, asset.id, [(page.id, [m])], _FALLBACK)
    first = (await db.execute(select(WebLibrary))).scalar_one()
    first_seen = first.first_seen_at
    last_seen_before = first.last_seen_at

    # Rescan
    await persist_web_libraries(db, asset.id, [(page.id, [m])], _FALLBACK)
    libs = (await db.execute(select(WebLibrary))).scalars().all()
    assert len(libs) == 1
    assert libs[0].first_seen_at == first_seen
    assert libs[0].last_seen_at >= last_seen_before


@pytest.mark.asyncio
async def test_metadata_lookup_populates_repo_homepage(db):
    asset, page = await _make_asset_and_page(db)
    m = WebLibraryMatch(library_name="jquery", version="3.6.0",
                        source_url="https://code.jquery.com/jquery-3.6.0.min.js",
                        has_sri=False, is_self_hosted=False)
    await persist_web_libraries(db, asset.id, [(page.id, [m])], _FALLBACK)
    lib = (await db.execute(select(WebLibrary))).scalar_one()
    assert "github.com" in (lib.repository_url or "")
    assert "jquery.com" in (lib.homepage_url or "")


@pytest.mark.asyncio
async def test_clean_library_has_no_vulns_and_severity_max_null(db):
    asset, page = await _make_asset_and_page(db)
    m = WebLibraryMatch(library_name="bootstrap", version="5.0.0",
                        source_url="https://example.com/bootstrap-5.0.0.min.js",
                        has_sri=False, is_self_hosted=True)
    await persist_web_libraries(db, asset.id, [(page.id, [m])], _FALLBACK)
    lib = (await db.execute(select(WebLibrary))).scalar_one()
    assert lib.is_vulnerable is False
    assert lib.severity_max is None
