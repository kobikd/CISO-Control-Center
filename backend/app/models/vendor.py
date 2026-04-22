import enum
from datetime import datetime
from sqlalchemy import BigInteger, Integer, String, Enum, TIMESTAMP, Text, ForeignKey, Index, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import TypeDecorator
from app.database import Base


class BigIntegerPK(TypeDecorator):
    impl = BigInteger
    cache_ok = True

    def load_dialect_impl(self, dialect):
        if dialect.name == "sqlite":
            return dialect.type_descriptor(Integer())
        return dialect.type_descriptor(BigInteger())


class VendorCriticality(str, enum.Enum):
    tier_1 = "tier_1"
    tier_2 = "tier_2"
    tier_3 = "tier_3"


class BreachStatus(str, enum.Enum):
    none = "none"
    disclosed = "disclosed"
    active_incident = "active_incident"


class Vendor(Base):
    __tablename__ = "vendors"
    __table_args__ = (
        Index("ix_vendors_breach_status", "breach_status"),
    )

    id: Mapped[int] = mapped_column(BigIntegerPK, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    slug: Mapped[str] = mapped_column(String(100), unique=True, nullable=False)
    website: Mapped[str | None] = mapped_column(String(512))
    criticality: Mapped[VendorCriticality] = mapped_column(
        Enum(VendorCriticality), default=VendorCriticality.tier_3, nullable=False
    )
    breach_status: Mapped[BreachStatus] = mapped_column(
        Enum(BreachStatus), default=BreachStatus.none, nullable=False
    )
    breach_disclosed_at: Mapped[datetime | None] = mapped_column(TIMESTAMP, nullable=True)
    breach_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(TIMESTAMP, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        TIMESTAMP, default=datetime.utcnow, onupdate=datetime.utcnow
    )


class VendorPackageMapping(Base):
    __tablename__ = "vendor_package_mappings"
    __table_args__ = (
        UniqueConstraint("ecosystem", "package_name", name="uq_vpm_eco_pkg"),
        Index("ix_vpm_vendor", "vendor_id"),
    )

    id: Mapped[int] = mapped_column(BigIntegerPK, primary_key=True, autoincrement=True)
    ecosystem: Mapped[str] = mapped_column(String(20), nullable=False)
    package_name: Mapped[str] = mapped_column(String(255), nullable=False)
    vendor_id: Mapped[int] = mapped_column(
        BigIntegerPK, ForeignKey("vendors.id", ondelete="CASCADE"), nullable=False
    )
    created_by_user_id: Mapped[int | None] = mapped_column(
        BigIntegerPK, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(TIMESTAMP, default=datetime.utcnow)
