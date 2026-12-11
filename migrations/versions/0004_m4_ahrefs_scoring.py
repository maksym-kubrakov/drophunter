"""m4 ahrefs + scoring

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-11 19:00:00

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = '0004'
down_revision: Union[str, Sequence[str], None] = '0003'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

COLS = [
    ('ah_dr', sa.Numeric(5, 1)), ('ah_refdomains', sa.Integer()), ('ah_refdomains_dofollow', sa.Integer()),
    ('ah_backlinks', sa.BigInteger()), ('ah_traffic', sa.BigInteger()), ('ah_keywords', sa.Integer()),
    ('ah_linked_domains', sa.Integer()), ('ah_data', postgresql.JSONB()),
    ('ah_fetched_at', sa.DateTime(timezone=True)),
    ('score', sa.Integer()), ('score_parts', postgresql.JSONB()), ('badges', postgresql.ARRAY(sa.Text())),
    ('badge_why', postgresql.JSONB()), ('scored_at', sa.DateTime(timezone=True)),
    ('user_status_at', sa.DateTime(timezone=True)),
]


def upgrade() -> None:
    for name, typ in COLS:
        op.add_column('domains', sa.Column(name, typ, nullable=True))
    op.create_index('ix_domains_ah_fetched_at', 'domains', ['ah_fetched_at'])
    op.create_index('ix_domains_score', 'domains', ['score'])
    op.create_index('ix_domains_badges', 'domains', ['badges'], postgresql_using='gin')
    op.create_table(
        'ahrefs_snapshots',
        sa.Column('id', sa.BigInteger(), primary_key=True),
        sa.Column('domain_id', sa.BigInteger(), sa.ForeignKey('domains.id', ondelete='CASCADE'), nullable=False),
        sa.Column('at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('data', postgresql.JSONB()),
        sa.Column('run_id', sa.Integer(), sa.ForeignKey('runs.id', ondelete='SET NULL')),
    )
    op.create_index('ix_ahrefs_snapshots_domain_id', 'ahrefs_snapshots', ['domain_id'])


def downgrade() -> None:
    op.drop_table('ahrefs_snapshots')
    op.drop_index('ix_domains_badges', 'domains')
    op.drop_index('ix_domains_score', 'domains')
    op.drop_index('ix_domains_ah_fetched_at', 'domains')
    for name, _ in reversed(COLS):
        op.drop_column('domains', name)
