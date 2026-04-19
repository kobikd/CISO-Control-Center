from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from sqlalchemy.orm import DeclarativeBase
from app.config import get_settings


class Base(DeclarativeBase):
    pass


def make_engine(url: str):
    return create_async_engine(url, echo=False)


def make_session_factory(engine):
    return async_sessionmaker(engine, expire_on_commit=False)


_engine = make_engine(get_settings().database_url)
AsyncSessionLocal = make_session_factory(_engine)


async def get_db() -> AsyncSession:
    async with AsyncSessionLocal() as session:
        yield session
