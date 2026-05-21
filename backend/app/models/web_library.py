import enum
from datetime import datetime
from sqlalchemy import BigInteger, Integer, String, Enum, TIMESTAMP, Boolean, ForeignKey, Index, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import TypeDecorator
from app.database import Base


class BigIntegerPK(TypeDecorator):
    impl = BigInteger
    cache_ok = True

    def load_dialect_impl(self, dialect):
        if dialect.name == "sqlite":
            return dialect.type_descriptor(Integer())
        return dialect.type_descriptor(BigInteger())


class Severity(str, enum.Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class WebLibrary(Base):
    __tablename__ = "web_libraries"
    __table_args__ = (
        UniqueConstraint("asset_id", "library_name", "version", name="uq_web_lib_asset_name_version"),
        Index("ix_web_lib_asset", "asset_id"),
        Index("ix_web_lib_vulnerable", "is_vulnerable"),
        Index("ix_web_lib_name", "library_name"),
    )

    id: Mapped[int] = mapped_column(BigIntegerPK, primary_key=True, autoincrement=True)
    asset_id: Mapped[int] = mapped_column(
        BigIntegerPK, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    library_name: Mapped[str] = mapped_column(String(100), nullable=False)
    version: Mapped[str | None] = mapped_column(String(50), nullable=True)
    repository_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    homepage_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    is_self_hosted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    has_sri: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    source_url: Mapped[str] = mapped_column(String(1000), nullable=False)
    is_vulnerable: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    severity_max: Mapped[Severity | None] = mapped_column(Enum(Severity), nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(TIMESTAMP, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(TIMESTAMP, nullable=False)

    vulnerabilities: Mapped[list["WebLibraryVulnerability"]] = relationship(
        back_populates="web_library", cascade="all, delete-orphan", lazy="selectin",
    )
    page_appearances: Mapped[list["WebLibraryPageAppearance"]] = relationship(
        back_populates="web_library", cascade="all, delete-orphan", lazy="selectin",
    )


class WebLibraryVulnerability(Base):
    __tablename__ = "web_library_vulnerabilities"
    __table_args__ = (
        Index("ix_web_lib_vuln_parent", "web_library_id"),
    )

    id: Mapped[int] = mapped_column(BigIntegerPK, primary_key=True, autoincrement=True)
    web_library_id: Mapped[int] = mapped_column(
        BigIntegerPK, ForeignKey("web_libraries.id", ondelete="CASCADE"), nullable=False
    )
    identifier: Mapped[str] = mapped_column(String(50), nullable=False)
    severity: Mapped[Severity] = mapped_column(Enum(Severity), nullable=False)
    summary: Mapped[str] = mapped_column(String(500), nullable=False)
    info_url: Mapped[str | None] = mapped_column(String(500), nullable=True)

    web_library: Mapped["WebLibrary"] = relationship(back_populates="vulnerabilities")


class WebLibraryPageAppearance(Base):
    __tablename__ = "web_library_page_appearances"
    __table_args__ = (
        UniqueConstraint("web_library_id", "scan_page_result_id", name="uq_web_lib_page"),
    )

    id: Mapped[int] = mapped_column(BigIntegerPK, primary_key=True, autoincrement=True)
    web_library_id: Mapped[int] = mapped_column(
        BigIntegerPK, ForeignKey("web_libraries.id", ondelete="CASCADE"), nullable=False
    )
    scan_page_result_id: Mapped[int] = mapped_column(
        BigIntegerPK, ForeignKey("scan_page_results.id", ondelete="CASCADE"), nullable=False
    )
    first_seen_at: Mapped[datetime] = mapped_column(TIMESTAMP, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(TIMESTAMP, nullable=False)

    web_library: Mapped["WebLibrary"] = relationship(back_populates="page_appearances")
