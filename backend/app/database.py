from typing import AsyncGenerator
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from sqlalchemy.orm import DeclarativeBase
from app.config import get_settings


class Base(DeclarativeBase):
    pass


def make_engine(url: str):
    settings = get_settings()
    return create_async_engine(url, echo=settings.db_echo, pool_pre_ping=True)


def make_session_factory(engine):
    return async_sessionmaker(engine, expire_on_commit=False)


# Module-level engine — initialized from settings at import time.
# In tests, call get_settings.cache_clear() before overriding DATABASE_URL
# to avoid stale cache pointing to the wrong URL.
_engine = make_engine(get_settings().database_url)
AsyncSessionLocal = make_session_factory(_engine)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    async with AsyncSessionLocal() as session:
        yield session
