from pydantic import BaseModel
from app.models.user import UserRole


class UserOut(BaseModel):
    id: int
    email: str
    name: str | None
    avatar_url: str | None
    role: UserRole

    model_config = {"from_attributes": True}
