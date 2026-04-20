import enum
from datetime import datetime
from sqlalchemy import BigInteger, Integer, String, Enum, TIMESTAMP, Text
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


class IntelCategory(str, enum.Enum):
    regulation = "regulation"
    zero_day = "zero-day"
    advisory = "advisory"
    news = "news"


class IntelAlert(Base):
    __tablename__ = "intel_alerts"

    id: Mapped[int] = mapped_column(BigIntegerPK, primary_key=True, autoincrement=True)
    source_name: Mapped[str] = mapped_column(String(100), nullable=False)
    source_url: Mapped[str | None] = mapped_column(String(512))
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    link: Mapped[str | None] = mapped_column(String(512))
    summary: Mapped[str | None] = mapped_column(Text)
    category: Mapped[IntelCategory] = mapped_column(Enum(IntelCategory), nullable=False)
    published_at: Mapped[datetime | None] = mapped_column(TIMESTAMP, nullable=True)
    ingested_at: Mapped[datetime] = mapped_column(TIMESTAMP, default=datetime.utcnow)
