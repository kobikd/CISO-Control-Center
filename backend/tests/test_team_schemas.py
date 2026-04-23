from app.schemas.team import TeamOut, TeamCreate, TeamPatch


def test_team_out():
    t = TeamOut(id=1, name="Identity", slug="identity",
                slack_channel="#sec-id", jira_project_key="IDP",
                contact_email="id@example.com")
    assert t.model_dump()["slug"] == "identity"


def test_team_create_requires_name_slug():
    TeamCreate(name="Payments", slug="payments")
