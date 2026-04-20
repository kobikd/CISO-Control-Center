from fastapi import APIRouter, Depends, HTTPException, Response, Cookie
from sqlalchemy.ext.asyncio import AsyncSession
from app.database import get_db
from app.auth.middleware import get_current_user
from app.auth.session import delete_session
from app.schemas.user import UserOut
from app.models.user import User

router = APIRouter(prefix="/auth", tags=["auth"])


@router.get("/login")
async def login(provider: str):
    # NOTE: When implementing the full OAuth2 callback in the Auth pillar:
    # After upserting the user row, count existing users. If this is the
    # first user (count == 1 after insert), set role = UserRole.admin.
    if provider not in ("google", "microsoft"):
        raise HTTPException(status_code=400, detail="Invalid provider")
    return {"message": f"OAuth2 flow for {provider} — configure client credentials to enable"}


@router.get("/me", response_model=UserOut)
async def me(current_user: User = Depends(get_current_user)):
    return current_user


@router.post("/logout")
async def logout(
    response: Response,
    session: str | None = Cookie(default=None),
    db: AsyncSession = Depends(get_db),
):
    if session:
        await delete_session(db, session)
    response.delete_cookie("session")
    return {"message": "Logged out"}
