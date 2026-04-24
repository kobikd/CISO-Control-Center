from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.database import get_db
from app.auth.middleware import get_current_user, require_admin
from app.models.team import Team
from app.models.user import User
from app.schemas.team import TeamOut, TeamCreate, TeamPatch

router = APIRouter(prefix="/teams", tags=["teams"])


@router.get("", response_model=list[TeamOut])
async def list_teams(db: AsyncSession = Depends(get_db),
                     _: User = Depends(get_current_user)):
    result = await db.execute(select(Team).order_by(Team.name))
    return list(result.scalars().all())


@router.post("", response_model=TeamOut, status_code=status.HTTP_201_CREATED)
async def create_team(payload: TeamCreate,
                      db: AsyncSession = Depends(get_db),
                      _: User = Depends(require_admin)):
    t = Team(**payload.model_dump())
    db.add(t)
    try:
        await db.commit()
    except Exception:
        await db.rollback()
        raise HTTPException(status_code=400, detail="Team name or slug already exists")
    await db.refresh(t)
    return t


@router.patch("/{team_id}", response_model=TeamOut)
async def patch_team(team_id: int, patch: TeamPatch,
                     db: AsyncSession = Depends(get_db),
                     _: User = Depends(require_admin)):
    t = await db.get(Team, team_id)
    if not t:
        raise HTTPException(status_code=404, detail="Team not found")
    for k, v in patch.model_dump(exclude_unset=True).items():
        setattr(t, k, v)
    await db.commit()
    await db.refresh(t)
    return t
