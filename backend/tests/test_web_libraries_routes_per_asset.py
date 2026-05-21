import pytest
from datetime import datetime
from sqlalchemy import select

from app.models.asset import Asset, AssetType, AssetStatus
from app.models.web_library import WebLibrary, WebLibraryVulnerability, Severity


async def _seed(db, asset, name, version, severity_max=None, vulns=None):
    lib = WebLibrary(
        asset_id=asset.id, library_name=name, version=version,
        repository_url=None, homepage_url=None,
        is_self_hosted=False, has_sri=False,
        source_url=f"https://cdn.example.com/{name}-{version}.js",
        is_vulnerable=bool(vulns), severity_max=severity_max,
        first_seen_at=datetime.utcnow(), last_seen_at=datetime.utcnow(),
    )
    db.add(lib)
    await db.flush()
    for v in (vulns or []):
        db.add(WebLibraryVulnerability(
            web_library_id=lib.id, identifier=v["id"],
            severity=Severity(v["sev"]), summary=v["sum"],
        ))
    await db.commit()


@pytest.mark.asyncio
async def test_returns_sorted_libraries_vulnerable_first(db, admin_token, client):
    asset = Asset(name="example.com", url="https://example.com",
                  type=AssetType.domain, status=AssetStatus.active)
    db.add(asset); await db.commit(); await db.refresh(asset)
    await _seed(db, asset, "react", "18.2.0")
    await _seed(db, asset, "jquery", "1.7.0", severity_max=Severity.medium,
                vulns=[{"id": "CVE-2020-11022", "sev": "medium", "sum": "XSS in jQuery"}])

    resp = await client.get(
        f"/api/v1/assets/{asset.id}/web-libraries",
        cookies={"session": admin_token},
    )
    assert resp.status_code == 200
    body = resp.json()
    names = [l["library_name"] for l in body["libraries"]]
    assert names[0] == "jquery"  # vulnerable first
    assert names[1] == "react"


@pytest.mark.asyncio
async def test_unknown_asset_returns_404(db, admin_token, client):
    resp = await client.get(
        "/api/v1/assets/99999/web-libraries",
        cookies={"session": admin_token},
    )
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_requires_auth(db, client, monkeypatch):
    from app.config import get_settings
    settings = get_settings()
    monkeypatch.setattr(settings, "dev_auth_bypass", False)
    asset = Asset(name="example.com", url="https://example.com",
                  type=AssetType.domain, status=AssetStatus.active)
    db.add(asset); await db.commit(); await db.refresh(asset)
    resp = await client.get(f"/api/v1/assets/{asset.id}/web-libraries")
    assert resp.status_code in (401, 403)
