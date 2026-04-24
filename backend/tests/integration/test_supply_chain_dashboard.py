import pytest
from datetime import datetime
from app.models.asset import Asset, AssetType
from app.models.team import Team
from app.models.vendor import Vendor, VendorCriticality, BreachStatus
from app.models.library import Library, Ecosystem, LicenseType


@pytest.mark.asyncio
async def test_supply_chain_dashboard_shape(client, mysql_db, admin_token):
    t = Team(name="Identity", slug="identity", slack_channel="#sec-identity")
    mysql_db.add(t)
    await mysql_db.commit()
    await mysql_db.refresh(t)

    a1 = Asset(name="idp.example.com", type=AssetType.domain, team_id=t.id)
    a2 = Asset(name="www.example.com", type=AssetType.domain)
    mysql_db.add_all([a1, a2])
    await mysql_db.commit()
    await mysql_db.refresh(a1)
    await mysql_db.refresh(a2)

    okta = Vendor(name="Okta", slug="okta", criticality=VendorCriticality.tier_1,
                  breach_status=BreachStatus.active_incident,
                  breach_notes="session token exfiltration",
                  breach_disclosed_at=datetime.utcnow())
    aws = Vendor(name="AWS", slug="aws", criticality=VendorCriticality.tier_1)
    mysql_db.add_all([okta, aws])
    await mysql_db.commit()
    await mysql_db.refresh(okta)
    await mysql_db.refresh(aws)

    mysql_db.add_all([
        Library(asset_id=a1.id, name="okta-auth-js", ecosystem=Ecosystem.npm,
                license_type=LicenseType.mit, vendor_id=okta.id,
                is_actively_exploited=True),
        Library(asset_id=a2.id, name="boto3", ecosystem=Ecosystem.pypi,
                license_type=LicenseType.apache_2_0, vendor_id=aws.id),
    ])
    await mysql_db.commit()

    r = await client.get("/api/v1/dashboard/supply-chain",
                         cookies={"session": admin_token})
    assert r.status_code == 200
    body = r.json()

    # Incident banner populated with Okta's data.
    assert body["active_incident"] is not None
    assert body["active_incident"]["vendor_slug"] == "okta"
    assert body["active_incident"]["blast_radius_assets"] == 1
    assert body["active_incident"]["owning_team_slack"] == "#sec-identity"

    # Tier stats.
    assert body["tier_stats"]["tier_1_vendors"] == 2
    assert body["tier_stats"]["active_breaches"] == 1
    assert body["tier_stats"]["kev_matches"] == 1

    # Vendors list sorted with breached first.
    assert body["vendors"][0]["slug"] == "okta"

    # Matrix contains a row per vendor.
    assert {c["vendor_name"] for c in body["matrix"]} == {"Okta", "AWS"}
