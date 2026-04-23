import pytest
from app.models.team import Team
from app.models.asset import Asset, AssetType


@pytest.mark.asyncio
async def test_create_team(mysql_db):
    t = Team(
        name="Identity",
        slug="identity",
        slack_channel="#sec-identity",
        jira_project_key="IDP",
        contact_email="identity@example.com",
    )
    mysql_db.add(t)
    await mysql_db.commit()
    await mysql_db.refresh(t)
    assert t.id is not None


@pytest.mark.asyncio
async def test_asset_with_team(mysql_db):
    t = Team(name="Payments", slug="payments")
    mysql_db.add(t)
    await mysql_db.commit()
    await mysql_db.refresh(t)
    a = Asset(name="checkout.example.com", type=AssetType.domain, team_id=t.id)
    mysql_db.add(a)
    await mysql_db.commit()
    await mysql_db.refresh(a)
    assert a.team_id == t.id
