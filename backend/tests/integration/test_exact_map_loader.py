import pytest
from app.scanning.seed import seed_from_yaml
from app.scanning.exact_map_loader import load_exact_map
from app.scanning import vendor_resolver


@pytest.mark.asyncio
async def test_load_exact_map_populates_dict(mysql_db):
    vendor_resolver.EXACT_MAP.clear()
    await seed_from_yaml(mysql_db, "app/scanning/vendor_map.yaml")
    await load_exact_map(mysql_db)
    assert vendor_resolver.EXACT_MAP[("pypi", "boto3")] == "aws"
    assert vendor_resolver.EXACT_MAP[("npm", "okta-auth-js")] == "okta"
