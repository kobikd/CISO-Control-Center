import enum
from datetime import datetime
from sqlalchemy import BigInteger, String, Enum, TIMESTAMP, Integer, ForeignKey, Text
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


class AssetType(str, enum.Enum):
    domain = "domain"
    ip_range = "ip_range"
    cidr = "cidr"


class AssetStatus(str, enum.Enum):
    active = "active"
    paused = "paused"
    error = "error"


class ScanJobType(str, enum.Enum):
    vuln_scan = "vuln_scan"
    sca = "sca"
    ssl_check = "ssl_check"
    web_recon = "web_recon"


class ScanJobStatus(str, enum.Enum):
    pending = "pending"
    running = "running"
    done = "done"
    failed = "failed"


class Asset(Base):
    __tablename__ = "assets"

    id: Mapped[int] = mapped_column(BigIntegerPK, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    url: Mapped[str | None] = mapped_column(String(512))
    ip_range: Mapped[str | None] = mapped_column(String(255))
    type: Mapped[AssetType] = mapped_column(Enum(AssetType), nullable=False)
    status: Mapped[AssetStatus] = mapped_column(Enum(AssetStatus), default=AssetStatus.active, nullable=False)
    scan_interval_hours: Mapped[int] = mapped_column(Integer, default=24, nullable=False)
    last_scan_at: Mapped[datetime | None] = mapped_column(TIMESTAMP, nullable=True)
    next_scan_at: Mapped[datetime | None] = mapped_column(TIMESTAMP, nullable=True)
    created_at: Mapped[datetime] = mapped_column(TIMESTAMP, default=datetime.utcnow)
    deleted_at: Mapped[datetime | None] = mapped_column(TIMESTAMP, nullable=True)
    team_id: Mapped[int | None] = mapped_column(
        BigIntegerPK, ForeignKey("teams.id", ondelete="SET NULL"), nullable=True
    )


class ScanJob(Base):
    __tablename__ = "scan_jobs"

    id: Mapped[int] = mapped_column(BigIntegerPK, primary_key=True, autoincrement=True)
    asset_id: Mapped[int] = mapped_column(BigIntegerPK, ForeignKey("assets.id", ondelete="RESTRICT"), nullable=False)
    celery_task_id: Mapped[str | None] = mapped_column(String(255))
    type: Mapped[ScanJobType] = mapped_column(Enum(ScanJobType), nullable=False)
    status: Mapped[ScanJobStatus] = mapped_column(Enum(ScanJobStatus), default=ScanJobStatus.pending, nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(TIMESTAMP, nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(TIMESTAMP, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)


class ScanPageResult(Base):
    __tablename__ = "scan_page_results"

    id: Mapped[int] = mapped_column(BigIntegerPK, primary_key=True, autoincrement=True)
    scan_job_id: Mapped[int] = mapped_column(BigIntegerPK, ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False)
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    detections_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    screenshot_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    scanned_at: Mapped[datetime] = mapped_column(TIMESTAMP, default=datetime.utcnow, nullable=False)
