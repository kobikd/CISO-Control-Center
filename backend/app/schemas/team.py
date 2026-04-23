from pydantic import BaseModel


class TeamOut(BaseModel):
    id: int
    name: str
    slug: str
    slack_channel: str | None
    jira_project_key: str | None
    contact_email: str | None

    model_config = {"from_attributes": True}


class TeamCreate(BaseModel):
    name: str
    slug: str
    slack_channel: str | None = None
    jira_project_key: str | None = None
    contact_email: str | None = None


class TeamPatch(BaseModel):
    name: str | None = None
    slack_channel: str | None = None
    jira_project_key: str | None = None
    contact_email: str | None = None
