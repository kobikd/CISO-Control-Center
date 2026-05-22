"""scan_page_results

Revision ID: b3c4d5e6f7a8
Revises: 4ab5702a7f70
Create Date: 2026-05-14 00:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "b3c4d5e6f7a8"
down_revision: Union[str, None] = "4ab5702a7f70"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "scan_page_results",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("scan_job_id", sa.BigInteger(), nullable=False),
        sa.Column("url", sa.String(2048), nullable=False),
        sa.Column("http_status", sa.Integer(), nullable=True),
        sa.Column("detections_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("screenshot_path", sa.String(512), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("scanned_at", sa.TIMESTAMP(), nullable=False),
        sa.ForeignKeyConstraint(["scan_job_id"], ["scan_jobs.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_scan_page_results_scan_job_id", "scan_page_results", ["scan_job_id"])


def downgrade() -> None:
    op.drop_index("ix_scan_page_results_scan_job_id", "scan_page_results")
    op.drop_table("scan_page_results")
