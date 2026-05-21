import pytest
from datetime import datetime

from app.models.asset import Asset, AssetType, AssetStatus
from app.models.web_library import WebLibrary, WebLibraryVulnerability, Severity


async def _make_asset(db, name):
    a = Asset(name=name, url=f"https://{name}", type=AssetType.domain, status=AssetStatus.active)
    db.add(a); await db.commit(); await db.refresh(a)
    return a


async def _seed_lib(db, asset, name, version, sev=None, vuln_count=0):
    lib = WebLibrary(
        asset_id=asset.id, library_name=name, version=version,
        is_self_hosted=False, has_sri=False,
        source_url=f"https://cdn.example.com/{name}-{version}.js",
        is_vulnerable=bool(sev), severity_max=sev,
        first_seen_at=datetime.utcnow(), last_seen_at=datetime.utcnow(),
    )
    db.add(lib); await db.flush()
    for i in range(vuln_count):
        db.add(WebLibraryVulnerability(
            web_library_id=lib.id, identifier=f"CVE-2020-{i:04d}",
            severity=sev or Severity.medium, summary="seeded",
        ))
    await db.commit()


@pytest.mark.asyncio
async def test_global_list_paginates(db, admin_token, client):
    asset = await _make_asset(db, "example.com")
    for i in range(75):
        await _seed_lib(db, asset, f"lib-{i:02d}", "1.0.0")
    resp = await client.get("/api/v1/web-libraries", cookies={"session": admin_token})
    assert resp.status_code == 200
    body = resp.json()
    assert body["total"] == 75
    assert body["page"] == 1
    assert body["page_size"] == 50
    assert len(body["items"]) == 50

    resp2 = await client.get("/api/v1/web-libraries?page=2", cookies={"session": admin_token})
    assert len(resp2.json()["items"]) == 25


@pytest.mark.asyncio
async def test_filter_vulnerable_only(db, admin_token, client):
    asset = await _make_asset(db, "example.com")
    await _seed_lib(db, asset, "clean", "1.0.0")
    await _seed_lib(db, asset, "bad",   "1.0.0", sev=Severity.high, vuln_count=2)
    resp = await client.get("/api/v1/web-libraries?vulnerable=true", cookies={"session": admin_token})
    body = resp.json()
    assert body["total"] == 1
    assert body["items"][0]["library_name"] == "bad"
    assert body["items"][0]["vulnerability_count"] == 2


@pytest.mark.asyncio
async def test_filter_severity_csv(db, admin_token, client):
    asset = await _make_asset(db, "example.com")
    await _seed_lib(db, asset, "low",  "1.0", sev=Severity.low,    vuln_count=1)
    await _seed_lib(db, asset, "med",  "1.0", sev=Severity.medium, vuln_count=1)
    await _seed_lib(db, asset, "high", "1.0", sev=Severity.high,   vuln_count=1)
    await _seed_lib(db, asset, "crit", "1.0", sev=Severity.critical, vuln_count=1)
    resp = await client.get("/api/v1/web-libraries?severity=critical,high", cookies={"session": admin_token})
    body = resp.json()
    names = sorted(i["library_name"] for i in body["items"])
    assert names == ["crit", "high"]


@pytest.mark.asyncio
async def test_filter_library_name_and_asset_id(db, admin_token, client):
    a1 = await _make_asset(db, "a.example.com")
    a2 = await _make_asset(db, "b.example.com")
    await _seed_lib(db, a1, "jquery", "1.0.0")
    await _seed_lib(db, a2, "jquery", "2.0.0")
    await _seed_lib(db, a1, "react",  "18.0.0")

    resp = await client.get("/api/v1/web-libraries?library_name=jquery", cookies={"session": admin_token})
    assert resp.json()["total"] == 2

    resp2 = await client.get(f"/api/v1/web-libraries?asset_id={a1.id}", cookies={"session": admin_token})
    assert resp2.json()["total"] == 2


@pytest.mark.asyncio
async def test_page_size_clamped(db, admin_token, client):
    asset = await _make_asset(db, "example.com")
    for i in range(5):
        await _seed_lib(db, asset, f"lib-{i}", "1.0.0")
    resp = await client.get("/api/v1/web-libraries?page_size=999", cookies={"session": admin_token})
    assert resp.json()["page_size"] == 200


@pytest.mark.asyncio
async def test_single_row_detail(db, admin_token, client):
    asset = await _make_asset(db, "example.com")
    await _seed_lib(db, asset, "jquery", "3.6.0", sev=Severity.medium, vuln_count=1)
    lib_row = (await db.execute(
        __import__("sqlalchemy").text("SELECT id FROM web_libraries LIMIT 1")
    )).first()
    lib_id = lib_row[0]

    resp = await client.get(f"/api/v1/web-libraries/{lib_id}", cookies={"session": admin_token})
    assert resp.status_code == 200
    body = resp.json()
    assert body["library_name"] == "jquery"
    assert len(body["vulnerabilities"]) == 1


@pytest.mark.asyncio
async def test_single_row_404(db, admin_token, client):
    resp = await client.get("/api/v1/web-libraries/99999", cookies={"session": admin_token})
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_requires_auth(db, client, monkeypatch):
    from app.config import get_settings
    s = get_settings()
    monkeypatch.setattr(s, "dev_auth_bypass", False)
    resp = await client.get("/api/v1/web-libraries")
    assert resp.status_code in (401, 403)
    resp2 = await client.get("/api/v1/web-libraries/1")
    assert resp2.status_code in (401, 403)
