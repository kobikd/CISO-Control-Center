import hashlib
import secrets
from datetime import datetime, timedelta
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.models.user import Session, User
from app.config import get_settings


def generate_token() -> str:
    return secrets.token_hex(32)  # 64 hex chars


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


async def create_session(db: AsyncSession, user_id: int) -> str:
    token = generate_token()
    settings = get_settings()
    expires_at = datetime.utcnow() + timedelta(hours=settings.session_ttl_hours)
    session = Session(
        user_id=user_id,
        token_hash=hash_token(token),
        expires_at=expires_at,
    )
    db.add(session)
    await db.commit()
    return token


async def get_user_from_token(db: AsyncSession, token: str) -> User | None:
    token_hash = hash_token(token)
    result = await db.execute(
        select(Session).where(
            Session.token_hash == token_hash,
            Session.expires_at > datetime.utcnow(),
        )
    )
    session = result.scalar_one_or_none()
    if session is None:
        return None
    user_result = await db.execute(select(User).where(User.id == session.user_id))
    return user_result.scalar_one_or_none()


async def delete_session(db: AsyncSession, token: str) -> None:
    token_hash = hash_token(token)
    result = await db.execute(select(Session).where(Session.token_hash == token_hash))
    session = result.scalar_one_or_none()
    if session:
        await db.delete(session)
        await db.commit()
