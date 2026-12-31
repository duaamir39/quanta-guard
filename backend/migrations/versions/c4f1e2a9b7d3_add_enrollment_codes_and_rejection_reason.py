"""add enrollment codes and rejection reason

Revision ID: c4f1e2a9b7d3
Revises: 89ea7a0e4281
Create Date: 2026-12-31 10:42:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'c4f1e2a9b7d3'
down_revision: Union[str, Sequence[str], None] = '89ea7a0e4281'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'enrollment_codes',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('device_id', sa.String(length=100), nullable=False),
        sa.Column('code_hash', sa.String(length=64), nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('used_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            'created_at',
            sa.DateTime(timezone=True),
            server_default=sa.text('now()'),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('code_hash'),
    )

    op.create_index(
        op.f('ix_enrollment_codes_id'),
        'enrollment_codes',
        ['id'],
        unique=False,
    )
    op.create_index(
        op.f('ix_enrollment_codes_device_id'),
        'enrollment_codes',
        ['device_id'],
        unique=False,
    )

    op.add_column(
        'enrollment_requests',
        sa.Column('rejection_reason', sa.String(length=500), nullable=True),
    )


def downgrade() -> None:
    op.drop_column('enrollment_requests', 'rejection_reason')
    op.drop_index(
        op.f('ix_enrollment_codes_device_id'),
        table_name='enrollment_codes',
    )
    op.drop_index(
        op.f('ix_enrollment_codes_id'),
        table_name='enrollment_codes',
    )
    op.drop_table('enrollment_codes')
