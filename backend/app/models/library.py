import enum
from datetime import datetime
from sqlalchemy import BigInteger, Integer, String, Enum, TIMESTAMP, Boolean, ForeignKey, Index
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import TypeDecorator
from app.database import Base


class BigIntegerPK(TypeDecorator):
    """BigInteger that falls back to Integer on SQLite for autoincrement PK support."""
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


class Library(Base):
    __tablename__ = "libraries"
    __table_args__ = (
        Index("ix_lib_is_outdated", "is_outdated"),
    )

    id: Mapped[int] = mapped_column(BigIntegerPK, primary_key=True, autoincrement=True)
    asset_id: Mapped[int] = mapped_column(BigIntegerPK, ForeignKey("assets.id", ondelete="RESTRICT"), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    ecosystem: Mapped[Ecosystem] = mapped_column(Enum(Ecosystem), nullable=False)
    current_version: Mapped[str | None] = mapped_column(String(50))
    latest_version: Mapped[str | None] = mapped_column(String(50))
    license_type: Mapped[str | None] = mapped_column(String(50))
    is_outdated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    has_vulnerability: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    last_checked_at: Mapped[datetime | None] = mapped_column(TIMESTAMP, nullable=True)
