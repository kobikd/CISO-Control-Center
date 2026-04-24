from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.vendor import Vendor, VendorPackageMapping
from app.scanning import vendor_resolver


async def load_exact_map(db: AsyncSession) -> None:
    """Refresh the in-memory EXACT_MAP from the database."""
    rows = (await db.execute(
        select(
            VendorPackageMapping.ecosystem,
            VendorPackageMapping.package_name,
            Vendor.slug,
        ).join(Vendor, Vendor.id == VendorPackageMapping.vendor_id)
    )).all()
    vendor_resolver.EXACT_MAP = {(eco, name): slug for eco, name, slug in rows}
