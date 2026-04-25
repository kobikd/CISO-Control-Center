"""vendor_detections and web_recon

Revision ID: 4ab5702a7f70
Revises: 21ecbd24fde1
Create Date: 2026-04-25 15:49:11.564252

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '4ab5702a7f70'
down_revision: Union[str, Sequence[str], None] = '21ecbd24fde1'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute(
        "ALTER TABLE scan_jobs MODIFY COLUMN type "
        "ENUM('vuln_scan','sca','ssl_check','web_recon') NOT NULL"
    )

    op.create_table(
        "vendor_detections",
        sa.Column("id", sa.BigInteger(), autoincrement=True, primary_key=True, nullable=False),
        sa.Column(
            "asset_id", sa.BigInteger(),
            sa.ForeignKey("assets.id", ondelete="CASCADE"), nullable=False,
        ),
        sa.Column(
            "vendor_id", sa.BigInteger(),
            sa.ForeignKey("vendors.id", ondelete="CASCADE"), nullable=False,
        ),
        sa.Column(
            "signal_type",
            sa.Enum("header", "tls_issuer", "script_src", "cookie", "link_href",
                    name="detectionsignaltype"),
            nullable=False,
        ),
        sa.Column("signal_value", sa.String(length=512), nullable=False),
        sa.Column("first_seen_at", sa.TIMESTAMP(), nullable=False),
        sa.Column("last_seen_at", sa.TIMESTAMP(), nullable=False),
        sa.UniqueConstraint(
            "asset_id", "vendor_id", "signal_type", "signal_value",
            name="uq_detection_asset_vendor_signal",
        ),
    )
    op.create_index("ix_detection_asset", "vendor_detections", ["asset_id"])
    op.create_index("ix_detection_vendor", "vendor_detections", ["vendor_id"])


def downgrade() -> None:
    op.drop_index("ix_detection_vendor", table_name="vendor_detections")
    op.drop_index("ix_detection_asset", table_name="vendor_detections")
    op.drop_table("vendor_detections")
    op.execute(
        "ALTER TABLE scan_jobs MODIFY COLUMN type "
        "ENUM('vuln_scan','sca','ssl_check') NOT NULL"
    )
