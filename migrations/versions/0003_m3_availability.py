"""m3 availability

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-11 17:30:00

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = '0003'
down_revision: Union[str, Sequence[str], None] = '0002'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('domains', sa.Column('avail_status', sa.String(length=16), nullable=True))
    op.add_column('domains', sa.Column('avail_source', sa.String(length=64), nullable=True))
    op.add_column('domains', sa.Column('avail_detail', sa.Text(), nullable=True))
    op.add_column('domains', sa.Column('avail_registry_status', postgresql.ARRAY(sa.Text()), nullable=True))
    op.add_column('domains', sa.Column('avail_expires_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('domains', sa.Column('avail_checked_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('domains', sa.Column('avail_changed_at', sa.DateTime(timezone=True), nullable=True))
    op.create_index('ix_domains_avail_status', 'domains', ['avail_status'])
    op.create_index('ix_domains_avail_checked_at', 'domains', ['avail_checked_at'])
    op.create_table(
        'avail_checks',
        sa.Column('id', sa.BigInteger(), nullable=False),
        sa.Column('domain_id', sa.BigInteger(), nullable=False),
        sa.Column('at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('service', sa.String(length=64), nullable=False),
        sa.Column('status', sa.String(length=16), nullable=False),
        sa.Column('http_code', sa.Integer(), nullable=True),
        sa.Column('raw', sa.Text(), nullable=True),
        sa.Column('run_id', sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(['domain_id'], ['domains.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['run_id'], ['runs.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_avail_checks_domain_id', 'avail_checks', ['domain_id'])
    op.create_table(
        'service_state',
        sa.Column('service', sa.String(length=64), nullable=False),
        sa.Column('open_until', sa.DateTime(timezone=True), nullable=True),
        sa.Column('failures', sa.Integer(), server_default='0', nullable=False),
        sa.Column('last_error', sa.Text(), nullable=True),
        sa.Column('last_ok_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_fail_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('requests_total', sa.BigInteger(), server_default='0', nullable=False),
        sa.Column('throttled_total', sa.BigInteger(), server_default='0', nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.PrimaryKeyConstraint('service'),
    )


def downgrade() -> None:
    op.drop_table('service_state')
    op.drop_index('ix_avail_checks_domain_id', table_name='avail_checks')
    op.drop_table('avail_checks')
    op.drop_index('ix_domains_avail_checked_at', table_name='domains')
    op.drop_index('ix_domains_avail_status', table_name='domains')
    for c in ('avail_changed_at', 'avail_checked_at', 'avail_expires_at', 'avail_registry_status',
              'avail_detail', 'avail_source', 'avail_status'):
        op.drop_column('domains', c)
