import pytest
from datetime import datetime
from app.models.web_library import WebLibrary, Severity


@pytest.mark.asyncio
async def test_web_library_persists_and_round_trips(db):
    from app.models.asset import Asset, AssetType, AssetStatus
    asset = Asset(name="example.com", url="https://example.com",
                  type=AssetType.domain, status=AssetStatus.active)
    db.add(asset)
    await db.commit()
    await db.refresh(asset)

    lib = WebLibrary(
        asset_id=asset.id,
        library_name="jquery",
        version="3.6.0",
        repository_url="https://github.com/jquery/jquery",
        homepage_url="https://jquery.com",
        is_self_hosted=False,
        has_sri=False,
        source_url="https://code.jquery.com/jquery-3.6.0.min.js",
        is_vulnerable=True,
        severity_max=Severity.medium,
        first_seen_at=datetime.utcnow(),
        last_seen_at=datetime.utcnow(),
    )
    db.add(lib)
    await db.commit()
    await db.refresh(lib)
    assert lib.id is not None
    assert lib.severity_max == Severity.medium
