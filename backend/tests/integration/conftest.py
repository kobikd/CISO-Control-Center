import os
import pytest
import pytest_asyncio
from httpx import AsyncClient, ASGITransport
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker
from alembic.config import Config
from alembic import command
from datetime import datetime, timedelta
import redis.asyncio as aioredis

from app.database import Base, get_db
from app.models.user import User, OAuthProvider, UserRole, Session as UserSession
from app.auth.session import hash_token

# Dedicated test database on the same MySQL instance.
TEST_DB_URL = os.getenv(
    "TEST_DATABASE_URL",
    "mysql+asyncmy://ccc:ccc@mysql:3306/ccc_test",
)
REDIS_URL = os.getenv("TEST_REDIS_URL", "redis://redis:6379/1")


@pytest_asyncio.fixture
async def mysql_engine():
    # Sync engine for DDL — create_all against a clean DB.
    from sqlalchemy.ext.asyncio import create_async_engine as _create
    # The `ccc` user lacks privileges on the `mysql` system DB, so use root
    # (configured via MYSQL_ROOT_PASSWORD in compose) for DROP/CREATE DATABASE.
    admin_user = os.getenv("TEST_DB_ADMIN_USER", "root")
    admin_password = os.getenv("TEST_DB_ADMIN_PASSWORD", "root")
    admin_host = TEST_DB_URL.split("@", 1)[1].rsplit("/", 1)[0]
    root_url = f"mysql+asyncmy://{admin_user}:{admin_password}@{admin_host}/mysql"
    admin_engine = _create(root_url)
    async with admin_engine.begin() as conn:
        await conn.exec_driver_sql("DROP DATABASE IF EXISTS ccc_test")
        await conn.exec_driver_sql("CREATE DATABASE ccc_test")
        await conn.exec_driver_sql(
            "GRANT ALL PRIVILEGES ON ccc_test.* TO 'ccc'@'%%'"
        )
        await conn.exec_driver_sql("FLUSH PRIVILEGES")
    await admin_engine.dispose()

    engine = _create(TEST_DB_URL)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield engine
    await engine.dispose()


@pytest_asyncio.fixture
async def mysql_db(mysql_engine):
    factory = async_sessionmaker(mysql_engine, expire_on_commit=False)
    async with factory() as session:
        yield session


@pytest_asyncio.fixture
async def redis_client():
    client = aioredis.from_url(REDIS_URL, decode_responses=True)
    await client.flushdb()
    yield client
    await client.flushdb()
    await client.aclose()


@pytest_asyncio.fixture
async def admin_user(mysql_db):
    user = User(
        email="admin-int@test.com",
        name="Admin",
        oauth_provider=OAuthProvider.google,
        oauth_sub="google-sub-int-1",
        role=UserRole.admin,
    )
    mysql_db.add(user)
    await mysql_db.commit()
    await mysql_db.refresh(user)
    return user


@pytest_asyncio.fixture
async def admin_token(mysql_db, admin_user):
    token = "int-test-token-abcdef1234567890abcdef1234567890abcdef1234567890ab"
    session = UserSession(
        user_id=admin_user.id,
        token_hash=hash_token(token),
        expires_at=datetime.utcnow() + timedelta(hours=24),
    )
    mysql_db.add(session)
    await mysql_db.commit()
    return token


@pytest_asyncio.fixture
async def client(mysql_db):
    from app.main import app

    async def override_db():
        yield mysql_db

    app.dependency_overrides[get_db] = override_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c
    app.dependency_overrides.clear()
