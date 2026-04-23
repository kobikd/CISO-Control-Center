import pytest
from sqlalchemy import select
from app.models.vendor import Vendor
from app.scanning.seed import seed_default_vendor_map


@pytest.mark.asyncio
async def test_seed_default_vendor_map_seeds_aws(mysql_db):
    """Covers the wiring that main.py's startup hook relies on."""
    await seed_default_vendor_map(mysql_db)
    vendors = (await mysql_db.execute(select(Vendor))).scalars().all()
    assert any(v.slug == "aws" for v in vendors)
    assert any(v.slug == "okta" for v in vendors)
