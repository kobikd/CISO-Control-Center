import enum
from datetime import datetime
from sqlalchemy import (
    BigInteger, Integer, String, Enum, TIMESTAMP, ForeignKey, Index, UniqueConstraint,
)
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


class DetectionSignalType(str, enum.Enum):
    header = "header"
    tls_issuer = "tls_issuer"
    script_src = "script_src"
    cookie = "cookie"
    link_href = "link_href"


class VendorDetection(Base):
    __tablename__ = "vendor_detections"
    __table_args__ = (
        UniqueConstraint(
            "asset_id", "vendor_id", "signal_type", "signal_value",
            name="uq_detection_asset_vendor_signal",
        ),
        Index("ix_detection_asset", "asset_id"),
        Index("ix_detection_vendor", "vendor_id"),
    )

    id: Mapped[int] = mapped_column(BigIntegerPK, primary_key=True, autoincrement=True)
    asset_id: Mapped[int] = mapped_column(
        BigIntegerPK, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    vendor_id: Mapped[int] = mapped_column(
        BigIntegerPK, ForeignKey("vendors.id", ondelete="CASCADE"), nullable=False
    )
    signal_type: Mapped[DetectionSignalType] = mapped_column(
        Enum(DetectionSignalType), nullable=False
    )
    signal_value: Mapped[str] = mapped_column(String(512), nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(TIMESTAMP, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(TIMESTAMP, nullable=False)
