from app.schemas.dashboard import SupplyChainDashboard, IncidentBannerPayload, TierStats


def test_banner_when_no_incident_is_none():
    d = SupplyChainDashboard(
        active_incident=None,
        tier_stats=TierStats(tier_1_vendors=18, active_breaches=0, kev_matches=0, unowned_libraries=0),
        vendors=[],
        matrix=[],
    )
    assert d.active_incident is None


def test_incident_banner_payload():
    b = IncidentBannerPayload(
        vendor_slug="okta", vendor_name="Okta",
        title="session token exfiltration",
        blast_radius_assets=47, blast_radius_teams=12,
        disclosed_at=None, owning_team_name="Identity",
        owning_team_slack="#sec-identity",
    )
    assert b.vendor_slug == "okta"
