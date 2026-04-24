import pytest
from datetime import datetime, timedelta
from app.models.user import User, OAuthProvider, UserRole, Session as UserSession
from app.models.vendor import Vendor, VendorCriticality
from app.auth.session import hash_token


@pytest.mark.asyncio
async def test_patch_vendor_forbidden_for_analyst(client, mysql_db):
    analyst = User(email="a@t.com", name="A",
                   oauth_provider=OAuthProvider.google, oauth_sub="s-a",
                   role=UserRole.analyst)
    mysql_db.add(analyst)
    await mysql_db.commit()
    await mysql_db.refresh(analyst)
    tok = "analyst-token-" + "x" * 48
    mysql_db.add(UserSession(
        user_id=analyst.id, token_hash=hash_token(tok),
        expires_at=datetime.utcnow() + timedelta(hours=1),
    ))
    v = Vendor(name="V", slug="v", criticality=VendorCriticality.tier_3)
    mysql_db.add(v)
    await mysql_db.commit()
    await mysql_db.refresh(v)

    r = await client.patch(f"/api/v1/vendors/{v.id}",
                           json={"breach_status": "none"},
                           cookies={"session": tok})
    assert r.status_code == 403
