from fastapi import Cookie, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from app.database import get_db
from app.auth.session import get_user_from_token
from app.models.user import User, UserRole, OAuthProvider
from app.config import get_settings

_DEV_USER = User(
    id=1,
    email="dev@local",
    name="Dev User",
    avatar_url=None,
    oauth_provider=OAuthProvider.google,
    oauth_sub="dev",
    role=UserRole.admin,
)


async def get_current_user(
    session: str | None = Cookie(default=None),
    db: AsyncSession = Depends(get_db),
) -> User:
    if get_settings().dev_auth_bypass:
        return _DEV_USER
    if not session:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")
    user = await get_user_from_token(db, session)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired session")
    return user


async def require_admin(current_user: User = Depends(get_current_user)) -> User:
    from app.models.user import UserRole
    if current_user.role != UserRole.admin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin required")
    return current_user
