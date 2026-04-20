import pytest
import pytest_asyncio
from httpx import AsyncClient, ASGITransport
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker

from app.database import Base, get_db
from app.models.user import User, OAuthProvider, UserRole, Session as UserSession
from app.auth.session import hash_token
from datetime import datetime, timedelta

TEST_DB_URL = "sqlite+aiosqlite:///:memory:"


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine(TEST_DB_URL)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        yield session
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await engine.dispose()


@pytest_asyncio.fixture
async def admin_user(db):
    user = User(
        email="admin@test.com",
        name="Admin",
        oauth_provider=OAuthProvider.google,
        oauth_sub="google-sub-123",
        role=UserRole.admin,
    )
    db.add(user)
    await db.commit()
    await db.refresh(user)
    return user


@pytest_asyncio.fixture
async def admin_token(db, admin_user):
    token = "test-token-abcdef1234567890abcdef1234567890abcdef1234567890abcdef12345678"
    session = UserSession(
        user_id=admin_user.id,
        token_hash=hash_token(token),
        expires_at=datetime.utcnow() + timedelta(hours=24),
    )
    db.add(session)
    await db.commit()
    return token


@pytest_asyncio.fixture
async def client(db):
    from app.main import app
    async def override_db():
        yield db
    app.dependency_overrides[get_db] = override_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c
    app.dependency_overrides.clear()
