"""risk knowledge graph

Revision ID: 21ecbd24fde1
Revises: 08c83d8370e8
Create Date: 2026-04-23 04:52:42.211221

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '21ecbd24fde1'
down_revision: Union[str, Sequence[str], None] = '08c83d8370e8'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # teams
    op.create_table(
        "teams",
        sa.Column("id", sa.BigInteger(), autoincrement=True, primary_key=True, nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("slug", sa.String(length=100), nullable=False),
        sa.Column("slack_channel", sa.String(length=100), nullable=True),
        sa.Column("jira_project_key", sa.String(length=50), nullable=True),
        sa.Column("contact_email", sa.String(length=255), nullable=True),
        sa.Column("created_at", sa.TIMESTAMP(), nullable=False),
        sa.UniqueConstraint("name"),
        sa.UniqueConstraint("slug"),
    )

    # vendors
    op.create_table(
        "vendors",
        sa.Column("id", sa.BigInteger(), autoincrement=True, primary_key=True, nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("slug", sa.String(length=100), nullable=False),
        sa.Column("website", sa.String(length=512), nullable=True),
        sa.Column(
            "criticality",
            sa.Enum("tier_1", "tier_2", "tier_3", name="vendorcriticality"),
            nullable=False,
        ),
        sa.Column(
            "breach_status",
            sa.Enum("none", "disclosed", "active_incident", name="breachstatus"),
            nullable=False,
        ),
        sa.Column("breach_disclosed_at", sa.TIMESTAMP(), nullable=True),
        sa.Column("breach_notes", sa.Text(), nullable=True),
        sa.Column("created_at", sa.TIMESTAMP(), nullable=False),
        sa.Column("updated_at", sa.TIMESTAMP(), nullable=False),
        sa.UniqueConstraint("name"),
        sa.UniqueConstraint("slug"),
    )
    op.create_index("ix_vendors_breach_status", "vendors", ["breach_status"])

    # vendor_package_mappings
    op.create_table(
        "vendor_package_mappings",
        sa.Column("id", sa.BigInteger(), autoincrement=True, primary_key=True, nullable=False),
        sa.Column("ecosystem", sa.String(length=20), nullable=False),
        sa.Column("package_name", sa.String(length=255), nullable=False),
        sa.Column("vendor_id", sa.BigInteger(), nullable=False),
        sa.Column("created_by_user_id", sa.BigInteger(), nullable=True),
        sa.Column("created_at", sa.TIMESTAMP(), nullable=False),
        sa.ForeignKeyConstraint(["vendor_id"], ["vendors.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.UniqueConstraint("ecosystem", "package_name", name="uq_vpm_eco_pkg"),
    )
    op.create_index("ix_vpm_vendor", "vendor_package_mappings", ["vendor_id"])

    # assets.team_id
    op.add_column("assets", sa.Column("team_id", sa.BigInteger(), nullable=True))
    op.create_foreign_key(
        "fk_assets_team", "assets", "teams", ["team_id"], ["id"], ondelete="SET NULL"
    )

    # libraries — new columns
    op.add_column("libraries", sa.Column("vendor_id", sa.BigInteger(), nullable=True))
    op.create_foreign_key(
        "fk_libraries_vendor", "libraries", "vendors", ["vendor_id"], ["id"], ondelete="SET NULL"
    )
    op.create_index("ix_lib_vendor", "libraries", ["vendor_id"])

    op.add_column("libraries", sa.Column("is_eol", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.create_index("ix_lib_is_eol", "libraries", ["is_eol"])

    op.add_column("libraries", sa.Column("is_actively_exploited", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.create_index("ix_lib_is_kev", "libraries", ["is_actively_exploited"])

    op.add_column("libraries", sa.Column("parent_library_id", sa.BigInteger(), nullable=True))
    op.create_foreign_key(
        "fk_libraries_parent", "libraries", "libraries",
        ["parent_library_id"], ["id"], ondelete="CASCADE"
    )
    op.create_index("ix_lib_parent", "libraries", ["parent_library_id"])

    op.add_column("libraries", sa.Column("depth", sa.SmallInteger(), nullable=False, server_default="0"))

    # license_type VARCHAR(50) -> ENUM
    license_enum = sa.Enum(
        "mit", "apache_2_0", "bsd_3_clause", "bsd_2_clause", "isc",
        "gpl_2", "gpl_3", "lgpl", "agpl", "mpl_2_0",
        "unlicense", "proprietary", "unknown",
        name="licensetype",
    )
    license_enum.create(op.get_bind(), checkfirst=True)

    op.execute(
        """
        UPDATE libraries SET license_type = CASE
            WHEN LOWER(license_type) IN ('mit', 'mit license') THEN 'mit'
            WHEN LOWER(license_type) IN ('apache-2.0', 'apache 2.0', 'apache license 2.0') THEN 'apache_2_0'
            WHEN LOWER(license_type) IN ('bsd-3-clause', 'bsd 3-clause') THEN 'bsd_3_clause'
            WHEN LOWER(license_type) IN ('bsd-2-clause', 'bsd 2-clause') THEN 'bsd_2_clause'
            WHEN LOWER(license_type) = 'isc' THEN 'isc'
            WHEN LOWER(license_type) IN ('gpl-2.0', 'gpl 2.0', 'gplv2') THEN 'gpl_2'
            WHEN LOWER(license_type) IN ('gpl-3.0', 'gpl 3.0', 'gplv3') THEN 'gpl_3'
            WHEN LOWER(license_type) LIKE 'lgpl%' THEN 'lgpl'
            WHEN LOWER(license_type) LIKE 'agpl%' THEN 'agpl'
            WHEN LOWER(license_type) IN ('mpl-2.0', 'mpl 2.0') THEN 'mpl_2_0'
            WHEN LOWER(license_type) = 'unlicense' THEN 'unlicense'
            WHEN LOWER(license_type) = 'proprietary' THEN 'proprietary'
            ELSE 'unknown'
        END
        """
    )
    op.alter_column(
        "libraries",
        "license_type",
        existing_type=sa.String(length=50),
        type_=license_enum,
        existing_nullable=True,
        nullable=False,
        server_default="unknown",
    )


def downgrade() -> None:
    op.alter_column(
        "libraries", "license_type",
        type_=sa.String(length=50),
        existing_type=sa.Enum(name="licensetype"),
        nullable=True,
        server_default=None,
    )
    sa.Enum(name="licensetype").drop(op.get_bind(), checkfirst=True)

    op.drop_column("libraries", "depth")
    op.drop_constraint("fk_libraries_parent", "libraries", type_="foreignkey")
    op.drop_index("ix_lib_parent", table_name="libraries")
    op.drop_column("libraries", "parent_library_id")
    op.drop_index("ix_lib_is_kev", table_name="libraries")
    op.drop_column("libraries", "is_actively_exploited")
    op.drop_index("ix_lib_is_eol", table_name="libraries")
    op.drop_column("libraries", "is_eol")
    op.drop_constraint("fk_libraries_vendor", "libraries", type_="foreignkey")
    op.drop_index("ix_lib_vendor", table_name="libraries")
    op.drop_column("libraries", "vendor_id")

    op.drop_constraint("fk_assets_team", "assets", type_="foreignkey")
    op.drop_column("assets", "team_id")

    op.drop_table("vendor_package_mappings")

    op.drop_index("ix_vendors_breach_status", table_name="vendors")
    op.drop_table("vendors")

    op.drop_table("teams")
