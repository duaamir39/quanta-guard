"""phase 3 auth protocol and sessions

Revision ID: d7e2f4a8b1c9
Revises: c4f1e2a9b7d3
Create Date: 2026-12-31 11:40:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'd7e2f4a8b1c9'
down_revision: Union[str, Sequence[str], None] = 'c4f1e2a9b7d3'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Ephemeral Phase 1/2 challenges lack ML-KEM keys and challenge_id; clear them
    # before adding required Phase 3 columns.
    op.execute("DELETE FROM auth_challenges")

    op.add_column(
        'auth_challenges',
        sa.Column('challenge_id', sa.String(length=36), nullable=False),
    )
    op.add_column(
        'auth_challenges',
        sa.Column('kem_public_key', sa.LargeBinary(), nullable=False),
    )
    op.add_column(
        'auth_challenges',
        sa.Column('kem_secret_key_enc', sa.LargeBinary(), nullable=True),
    )
    op.add_column(
        'auth_challenges',
        sa.Column('expires_at_unix', sa.BigInteger(), nullable=False),
    )

    op.create_index(
        op.f('ix_auth_challenges_challenge_id'),
        'auth_challenges',
        ['challenge_id'],
        unique=True,
    )
    op.create_index(
        op.f('ix_auth_challenges_device_id'),
        'auth_challenges',
        ['device_id'],
        unique=False,
    )

    op.create_table(
        'auth_sessions',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('session_id', sa.String(length=36), nullable=False),
        sa.Column('device_id', sa.String(length=100), nullable=False),
        sa.Column('mac_address', sa.String(length=17), nullable=False),
        sa.Column('ip_address', sa.String(length=45), nullable=False),
        sa.Column('challenge_id', sa.String(length=36), nullable=True),
        sa.Column('token_hash', sa.String(length=64), nullable=False),
        sa.Column(
            'issued_at',
            sa.DateTime(timezone=True),
            server_default=sa.text('now()'),
            nullable=False,
        ),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(['device_id'], ['devices.device_id']),
        sa.ForeignKeyConstraint(
            ['challenge_id'],
            ['auth_challenges.challenge_id'],
            ondelete='SET NULL',
        ),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('challenge_id'),
        sa.UniqueConstraint('token_hash'),
    )
    op.create_index(
        op.f('ix_auth_sessions_id'),
        'auth_sessions',
        ['id'],
        unique=False,
    )
    op.create_index(
        op.f('ix_auth_sessions_session_id'),
        'auth_sessions',
        ['session_id'],
        unique=True,
    )
    op.create_index(
        op.f('ix_auth_sessions_device_id'),
        'auth_sessions',
        ['device_id'],
        unique=False,
    )
    op.create_index(
        op.f('ix_auth_sessions_mac_address'),
        'auth_sessions',
        ['mac_address'],
        unique=False,
    )
    op.create_index(
        op.f('ix_auth_sessions_ip_address'),
        'auth_sessions',
        ['ip_address'],
        unique=False,
    )
    op.create_index(
        'uq_auth_sessions_active_mac',
        'auth_sessions',
        ['mac_address'],
        unique=True,
        postgresql_where=sa.text('revoked_at IS NULL'),
    )
    op.create_index(
        'uq_auth_sessions_active_ip',
        'auth_sessions',
        ['ip_address'],
        unique=True,
        postgresql_where=sa.text('revoked_at IS NULL'),
    )


def downgrade() -> None:
    op.drop_index(
        'uq_auth_sessions_active_ip',
        table_name='auth_sessions',
        postgresql_where=sa.text('revoked_at IS NULL'),
    )
    op.drop_index(
        'uq_auth_sessions_active_mac',
        table_name='auth_sessions',
        postgresql_where=sa.text('revoked_at IS NULL'),
    )
    op.drop_index(op.f('ix_auth_sessions_ip_address'), table_name='auth_sessions')
    op.drop_index(op.f('ix_auth_sessions_mac_address'), table_name='auth_sessions')
    op.drop_index(op.f('ix_auth_sessions_device_id'), table_name='auth_sessions')
    op.drop_index(op.f('ix_auth_sessions_session_id'), table_name='auth_sessions')
    op.drop_index(op.f('ix_auth_sessions_id'), table_name='auth_sessions')
    op.drop_table('auth_sessions')

    op.drop_index(op.f('ix_auth_challenges_device_id'), table_name='auth_challenges')
    op.drop_index(op.f('ix_auth_challenges_challenge_id'), table_name='auth_challenges')
    op.drop_column('auth_challenges', 'expires_at_unix')
    op.drop_column('auth_challenges', 'kem_secret_key_enc')
    op.drop_column('auth_challenges', 'kem_public_key')
    op.drop_column('auth_challenges', 'challenge_id')
