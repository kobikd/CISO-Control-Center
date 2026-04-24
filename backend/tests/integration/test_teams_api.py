import pytest


@pytest.mark.asyncio
async def test_create_and_list_team(client, admin_token):
    r = await client.post("/api/v1/teams",
                          json={"name": "Identity", "slug": "identity",
                                "slack_channel": "#sec-identity"},
                          cookies={"session": admin_token})
    assert r.status_code == 201, r.text

    r = await client.get("/api/v1/teams", cookies={"session": admin_token})
    assert r.status_code == 200
    assert any(t["slug"] == "identity" for t in r.json())


@pytest.mark.asyncio
async def test_patch_team(client, admin_token):
    r = await client.post("/api/v1/teams",
                          json={"name": "Payments", "slug": "payments"},
                          cookies={"session": admin_token})
    tid = r.json()["id"]
    r2 = await client.patch(f"/api/v1/teams/{tid}",
                           json={"jira_project_key": "PAY"},
                           cookies={"session": admin_token})
    assert r2.status_code == 200
    assert r2.json()["jira_project_key"] == "PAY"
