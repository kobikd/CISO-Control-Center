"""Minimal seed for browser-level QA of the /vendors page.

Idempotent — safe to re-run. Prints the session cookie for Playwright handoff.
"""
import asyncio
import hashlib
import os
from datetime import datetime, timedelta

from sqlalchemy import select

os.environ.setdefault("DATABASE_URL", "mysql+asyncmy://ccc:ccc@mysql:3306/ccc")

from app.database import AsyncSessionLocal
from app.models.asset import Asset, AssetType, AssetStatus
from app.models.library import Library, Ecosystem, LicenseType
from app.models.user import Session as SessionModel, User, UserRole, OAuthProvider
from app.models.vendor import Vendor, VendorCriticality, BreachStatus
from app.models.team import Team

QA_TOKEN = "qabrowser" + "0" * 55  # stable — DEV ONLY, not a real secret


async def ensure_user(db) -> User:
    u = (await db.execute(select(User).where(User.email == "qa@local"))).scalar_one_or_none()
    if u:
        return u
    u = User(
        email="qa@local", name="QA Admin", role=UserRole.admin,
        oauth_provider=OAuthProvider.google, oauth_sub="qa-local",
    )
    db.add(u)
    await db.flush()
    return u


async def ensure_session(db, user_id: int):
    token_hash = hashlib.sha256(QA_TOKEN.encode()).hexdigest()
    existing = (await db.execute(
        select(SessionModel).where(SessionModel.token_hash == token_hash)
    )).scalar_one_or_none()
    if existing:
        existing.expires_at = datetime.utcnow() + timedelta(hours=24)
        return
    db.add(SessionModel(
        user_id=user_id, token_hash=token_hash,
        expires_at=datetime.utcnow() + timedelta(hours=24),
    ))


async def ensure_team(db, slug: str, name: str) -> Team:
    t = (await db.execute(select(Team).where(Team.slug == slug))).scalar_one_or_none()
    if t:
        return t
    t = Team(
        slug=slug, name=name, slack_channel=f"#{slug}",
        jira_project_key=slug.upper(), contact_email=f"{slug}@local",
    )
    db.add(t)
    await db.flush()
    return t


async def ensure_vendor(db, slug: str, **kw) -> Vendor:
    v = (await db.execute(select(Vendor).where(Vendor.slug == slug))).scalar_one_or_none()
    if v:
        for k, val in kw.items():
            setattr(v, k, val)
        return v
    v = Vendor(slug=slug, **kw)
    db.add(v)
    await db.flush()
    return v


async def ensure_asset(db, name: str, team_id: int) -> Asset:
    a = (await db.execute(
        select(Asset).where(Asset.name == name)
    )).scalar_one_or_none()
    if a:
        return a
    a = Asset(
        name=name, url=f"https://{name}.local",
        type=AssetType.domain, status=AssetStatus.active,
        team_id=team_id, scan_interval_hours=24,
    )
    db.add(a)
    await db.flush()
    return a


async def ensure_library(
    db, *, asset_id: int, name: str, version: str | None,
    ecosystem: Ecosystem, vendor_id: int | None,
    license_type: LicenseType = LicenseType.mit,
    is_actively_exploited: bool = False, is_eol: bool = False,
):
    existing = (await db.execute(select(Library).where(
        Library.asset_id == asset_id,
        Library.name == name,
        Library.ecosystem == ecosystem,
    ))).scalar_one_or_none()
    if existing:
        existing.current_version = version
        existing.vendor_id = vendor_id
        existing.license_type = license_type
        existing.is_actively_exploited = is_actively_exploited
        existing.is_eol = is_eol
        return
    db.add(Library(
        asset_id=asset_id, name=name, current_version=version, ecosystem=ecosystem,
        vendor_id=vendor_id, license_type=license_type,
        is_actively_exploited=is_actively_exploited, is_eol=is_eol,
    ))


async def main():
    async with AsyncSessionLocal() as db:
        u = await ensure_user(db)
        await ensure_session(db, u.id)

        platform = await ensure_team(db, "platform", "Platform")
        data_eng = await ensure_team(db, "data", "Data Eng")

        okta = await ensure_vendor(
            db, "okta", name="Okta",
            criticality=VendorCriticality.tier_1,
            breach_status=BreachStatus.active_incident,
            breach_notes="Session token theft — QA test",
            breach_disclosed_at=datetime.utcnow() - timedelta(hours=6),
        )
        aws = await ensure_vendor(
            db, "aws", name="Amazon Web Services",
            criticality=VendorCriticality.tier_1,
            breach_status=BreachStatus.none,
        )
        apache = await ensure_vendor(
            db, "apache", name="Apache Software Foundation",
            criticality=VendorCriticality.tier_2,
            breach_status=BreachStatus.disclosed,
            breach_notes="CVE-2021-44228 (historical)",
        )
        await ensure_vendor(
            db, "microsoft", name="Microsoft",
            criticality=VendorCriticality.tier_3,
            breach_status=BreachStatus.none,
        )

        a1 = await ensure_asset(db, "auth-service", platform.id)
        a2 = await ensure_asset(db, "pipeline", data_eng.id)
        a3 = await ensure_asset(db, "legacy-api", platform.id)

        await ensure_library(
            db, asset_id=a1.id, name="okta-sdk", version="1.2.0",
            ecosystem=Ecosystem.npm, vendor_id=okta.id, is_actively_exploited=True,
        )
        await ensure_library(
            db, asset_id=a1.id, name="boto3", version="1.28.5",
            ecosystem=Ecosystem.pypi, vendor_id=aws.id,
        )
        await ensure_library(
            db, asset_id=a2.id, name="aws-sdk", version="3.5.0",
            ecosystem=Ecosystem.npm, vendor_id=aws.id,
        )
        await ensure_library(
            db, asset_id=a2.id, name="log4j-core", version="2.14.0",
            ecosystem=Ecosystem.maven, vendor_id=apache.id,
            license_type=LicenseType.apache_2_0,
            is_actively_exploited=True, is_eol=True,
        )
        await ensure_library(
            db, asset_id=a3.id, name="commons-lang", version="2.6",
            ecosystem=Ecosystem.maven, vendor_id=apache.id, is_eol=True,
        )
        # one unmapped library — drives the Unmapped button count + drawer flow
        await ensure_library(
            db, asset_id=a3.id, name="leftpad", version="1.0.0",
            ecosystem=Ecosystem.npm, vendor_id=None,
        )
        # GPL library to drive matrix GPL column
        await ensure_library(
            db, asset_id=a2.id, name="gnuhelper", version="1.0.0",
            ecosystem=Ecosystem.npm, vendor_id=apache.id,
            license_type=LicenseType.gpl_3,
        )

        await db.commit()

    print(f"COOKIE: session={QA_TOKEN}")


if __name__ == "__main__":
    asyncio.run(main())
