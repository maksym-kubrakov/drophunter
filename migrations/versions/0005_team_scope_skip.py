"""team: users roles, own sources, per-user statuses; popular domains (skip list)

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-11 20:00:00

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = '0005'
down_revision: Union[str, Sequence[str], None] = '0004'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('users', sa.Column('role', sa.String(16), server_default='member', nullable=False))
    op.add_column('users', sa.Column('active', sa.Boolean(), server_default=sa.true(), nullable=False))
    op.add_column('users', sa.Column('display_name', sa.String(64)))
    op.add_column('users', sa.Column('last_login_at', sa.DateTime(timezone=True)))
    op.execute("UPDATE users SET role = 'admin'")          # до M6 був лише адміністратор

    op.create_table('user_sources',
        sa.Column('user_id', sa.Integer(), sa.ForeignKey('users.id', ondelete='CASCADE'), primary_key=True),
        sa.Column('source_id', sa.Integer(), sa.ForeignKey('sources.id', ondelete='CASCADE'), primary_key=True),
        sa.Column('added_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False))
    op.create_index('ix_user_sources_source', 'user_sources', ['source_id'])

    op.create_table('user_domains',
        sa.Column('user_id', sa.Integer(), sa.ForeignKey('users.id', ondelete='CASCADE'), primary_key=True),
        sa.Column('domain_id', sa.BigInteger(), sa.ForeignKey('domains.id', ondelete='CASCADE'), primary_key=True),
        sa.Column('status', sa.String(32)),
        sa.Column('status_at', sa.DateTime(timezone=True)),
        sa.Column('note', sa.Text()))
    op.create_index('ix_user_domains_domain', 'user_domains', ['domain_id'])
    op.create_index('ix_user_domains_user_status', 'user_domains', ['user_id', 'status'])

    for t in ('uploads', 'runs', 'domain_events'):
        op.add_column(t, sa.Column('user_id', sa.Integer(), sa.ForeignKey('users.id', ondelete='SET NULL')))
        op.create_index(f'ix_{t}_user', t, ['user_id'])

    # усе наявне належить адміністратору
    op.execute("""INSERT INTO user_sources (user_id, source_id)
                  SELECT u.id, s.id FROM sources s, (SELECT min(id) AS id FROM users) u WHERE u.id IS NOT NULL""")
    op.execute("""INSERT INTO user_domains (user_id, domain_id, status, status_at, note)
                  SELECT u.id, d.id, d.user_status, d.user_status_at, d.notes
                  FROM domains d, (SELECT min(id) AS id FROM users) u
                  WHERE u.id IS NOT NULL AND (d.user_status IS NOT NULL OR d.notes IS NOT NULL)""")
    op.execute("UPDATE uploads SET user_id = (SELECT min(id) FROM users)")
    op.execute("""UPDATE settings SET key = 'results.views.u' || (SELECT min(id) FROM users)
                  WHERE key = 'results.views' AND EXISTS (SELECT 1 FROM users)""")
    op.drop_index('ix_domains_user_status', table_name='domains', if_exists=True)
    op.drop_column('domains', 'user_status')
    op.drop_column('domains', 'user_status_at')
    op.drop_column('domains', 'notes')

    # ГЕО може бути кількома кодами «IT,PL» (сайт з загальною зоною приходив у пачках різних країн)
    op.alter_column('sources', 'geo', type_=sa.String(64))
    op.alter_column('uploads', 'geo', type_=sa.String(64))

    op.create_table('popular_domains',
        sa.Column('name', sa.String(300), primary_key=True),
        sa.Column('rank', sa.Integer(), nullable=False))
    op.create_index('ix_popular_domains_rank', 'popular_domains', ['rank'])


def downgrade() -> None:
    op.drop_table('popular_domains')
    op.add_column('domains', sa.Column('notes', sa.Text()))
    op.add_column('domains', sa.Column('user_status_at', sa.DateTime(timezone=True)))
    op.add_column('domains', sa.Column('user_status', sa.String(32)))
    op.create_index('ix_domains_user_status', 'domains', ['user_status'])
    op.execute("""UPDATE domains d SET user_status = ud.status, user_status_at = ud.status_at, notes = ud.note
                  FROM user_domains ud WHERE ud.domain_id = d.id AND ud.user_id = (SELECT min(id) FROM users)""")
    for t in ('uploads', 'runs', 'domain_events'):
        op.drop_index(f'ix_{t}_user', table_name=t)
        op.drop_column(t, 'user_id')
    op.drop_table('user_domains')
    op.drop_table('user_sources')
    for c in ('last_login_at', 'display_name', 'active', 'role'):
        op.drop_column('users', c)
