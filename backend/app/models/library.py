import enum
from datetime import datetime
from sqlalchemy import BigInteger, Integer, String, Enum, TIMESTAMP, Boolean, ForeignKey, Index, SmallInteger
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


class Ecosystem(str, enum.Enum):
    npm = "npm"
    pypi = "pypi"
    maven = "maven"
    gem = "gem"


class LicenseType(str, enum.Enum):
    mit = "mit"
    apache_2_0 = "apache_2_0"
    bsd_3_clause = "bsd_3_clause"
    bsd_2_clause = "bsd_2_clause"
    isc = "isc"
    gpl_2 = "gpl_2"
    gpl_3 = "gpl_3"
    lgpl = "lgpl"
    agpl = "agpl"
    mpl_2_0 = "mpl_2_0"
    unlicense = "unlicense"
    proprietary = "proprietary"
    unknown = "unknown"


class Library(Base):
    __tablename__ = "libraries"
    __table_args__ = (
        Index("ix_lib_is_outdated", "is_outdated"),
        Index("ix_lib_vendor", "vendor_id"),
        Index("ix_lib_parent", "parent_library_id"),
        Index("ix_lib_is_kev", "is_actively_exploited"),
        Index("ix_lib_is_eol", "is_eol"),
    )

    id: Mapped[int] = mapped_column(BigIntegerPK, primary_key=True, autoincrement=True)
    asset_id: Mapped[int] = mapped_column(
        BigIntegerPK, ForeignKey("assets.id", ondelete="RESTRICT"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    ecosystem: Mapped[Ecosystem] = mapped_column(Enum(Ecosystem), nullable=False)
    current_version: Mapped[str | None] = mapped_column(String(50))
    latest_version: Mapped[str | None] = mapped_column(String(50))
    license_type: Mapped[LicenseType] = mapped_column(
        Enum(LicenseType), default=LicenseType.unknown, nullable=False
    )
    is_outdated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    has_vulnerability: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_eol: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_actively_exploited: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    vendor_id: Mapped[int | None] = mapped_column(
        BigIntegerPK, ForeignKey("vendors.id", ondelete="SET NULL"), nullable=True
    )
    parent_library_id: Mapped[int | None] = mapped_column(
        BigIntegerPK, ForeignKey("libraries.id", ondelete="CASCADE"), nullable=True
    )
    depth: Mapped[int] = mapped_column(SmallInteger, default=0, nullable=False)
    last_checked_at: Mapped[datetime | None] = mapped_column(TIMESTAMP, nullable=True)
