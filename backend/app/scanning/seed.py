from pathlib import Path
import yaml
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.vendor import Vendor, VendorCriticality, VendorPackageMapping


async def seed_from_yaml(db: AsyncSession, path: str | Path) -> None:
    """Idempotent: insert vendors and mappings if absent; never overwrite."""
    data = yaml.safe_load(Path(path).read_text())

    existing_slugs = {
        s for (s,) in (await db.execute(select(Vendor.slug))).all()
    }
    for v in data.get("vendors", []):
        if v["slug"] in existing_slugs:
            continue
        db.add(Vendor(
            slug=v["slug"],
            name=v["name"],
            website=v.get("website"),
            criticality=VendorCriticality(v.get("criticality", "tier_3")),
        ))
    await db.commit()

    slug_to_id = {
        s: i for (i, s) in (await db.execute(select(Vendor.id, Vendor.slug))).all()
    }
    existing_pairs = {
        (e, n) for (e, n) in (
            await db.execute(select(VendorPackageMapping.ecosystem, VendorPackageMapping.package_name))
        ).all()
    }
    for m in data.get("package_mappings", []):
        key = (m["ecosystem"], m["name"])
        if key in existing_pairs:
            continue
        vid = slug_to_id.get(m["vendor"])
        if not vid:
            continue
        db.add(VendorPackageMapping(
            ecosystem=m["ecosystem"],
            package_name=m["name"],
            vendor_id=vid,
        ))
    await db.commit()
