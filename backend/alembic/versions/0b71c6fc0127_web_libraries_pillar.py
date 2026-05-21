"""web libraries pillar

Revision ID: 0b71c6fc0127
Revises: b3c4d5e6f7a8
Create Date: 2026-05-21 12:51:44.170061

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '0b71c6fc0127'
down_revision: Union[str, Sequence[str], None] = 'b3c4d5e6f7a8'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # web_libraries (parent)
    op.create_table(
        'web_libraries',
        sa.Column('id', sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column('asset_id', sa.BigInteger(), nullable=False),
        sa.Column('library_name', sa.String(length=100), nullable=False),
        sa.Column('version', sa.String(length=50), nullable=True),
        sa.Column('repository_url', sa.String(length=500), nullable=True),
        sa.Column('homepage_url', sa.String(length=500), nullable=True),
        sa.Column('is_self_hosted', sa.Boolean(), nullable=False),
        sa.Column('has_sri', sa.Boolean(), nullable=False),
        sa.Column('source_url', sa.String(length=1000), nullable=False),
        sa.Column('is_vulnerable', sa.Boolean(), nullable=False),
        sa.Column('severity_max', sa.Enum('low', 'medium', 'high', 'critical', name='severity'), nullable=True),
        sa.Column('first_seen_at', sa.TIMESTAMP(), nullable=False),
        sa.Column('last_seen_at', sa.TIMESTAMP(), nullable=False),
        sa.ForeignKeyConstraint(['asset_id'], ['assets.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('asset_id', 'library_name', 'version', name='uq_web_lib_asset_name_version'),
    )
    op.create_index('ix_web_lib_asset', 'web_libraries', ['asset_id'], unique=False)
    op.create_index('ix_web_lib_name', 'web_libraries', ['library_name'], unique=False)
    op.create_index('ix_web_lib_vulnerable', 'web_libraries', ['is_vulnerable'], unique=False)

    # web_library_vulnerabilities (child of web_libraries)
    op.create_table(
        'web_library_vulnerabilities',
        sa.Column('id', sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column('web_library_id', sa.BigInteger(), nullable=False),
        sa.Column('identifier', sa.String(length=50), nullable=False),
        sa.Column('severity', sa.Enum('low', 'medium', 'high', 'critical', name='severity'), nullable=False),
        sa.Column('summary', sa.String(length=500), nullable=False),
        sa.Column('info_url', sa.String(length=500), nullable=True),
        sa.ForeignKeyConstraint(['web_library_id'], ['web_libraries.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_web_lib_vuln_parent', 'web_library_vulnerabilities', ['web_library_id'], unique=False)

    # web_library_page_appearances (child of web_libraries + scan_page_results)
    op.create_table(
        'web_library_page_appearances',
        sa.Column('id', sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column('web_library_id', sa.BigInteger(), nullable=False),
        sa.Column('scan_page_result_id', sa.BigInteger(), nullable=False),
        sa.Column('first_seen_at', sa.TIMESTAMP(), nullable=False),
        sa.Column('last_seen_at', sa.TIMESTAMP(), nullable=False),
        sa.ForeignKeyConstraint(['scan_page_result_id'], ['scan_page_results.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['web_library_id'], ['web_libraries.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('web_library_id', 'scan_page_result_id', name='uq_web_lib_page'),
    )


def downgrade() -> None:
    # Drop children first, then parent
    op.drop_table('web_library_page_appearances')
    op.drop_index('ix_web_lib_vuln_parent', table_name='web_library_vulnerabilities')
    op.drop_table('web_library_vulnerabilities')
    op.drop_index('ix_web_lib_vulnerable', table_name='web_libraries')
    op.drop_index('ix_web_lib_name', table_name='web_libraries')
    op.drop_index('ix_web_lib_asset', table_name='web_libraries')
    op.drop_table('web_libraries')
