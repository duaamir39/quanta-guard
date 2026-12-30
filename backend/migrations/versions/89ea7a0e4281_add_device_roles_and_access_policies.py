
"""add device roles and access policies

Revision ID: 89ea7a0e4281
Revises: 21670ae214ef
Create Date: 2026-12-30 19:02:18.998892

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '89ea7a0e4281'
down_revision: Union[str, Sequence[str], None] = '21670ae214ef'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'access_policies',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('role', sa.String(length=50), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('allowed_networks', sa.JSON(), nullable=False),
        sa.Column('allowed_ports', sa.JSON(), nullable=False),
        sa.Column('is_active', sa.Boolean(), nullable=False),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('role')
    )

    op.create_index(
        op.f('ix_access_policies_id'),
        'access_policies',
        ['id'],
        unique=False
    )

    op.add_column(
        'devices',
        sa.Column('role', sa.String(length=50), nullable=True)
    )

    op.execute(
        "UPDATE devices SET role = 'unassigned' WHERE role IS NULL"
    )

    op.alter_column(
        'devices',
        'role',
        existing_type=sa.String(length=50),
        nullable=False
    )


def downgrade() -> None:
    op.drop_column('devices', 'role')
    op.drop_index(
        op.f('ix_access_policies_id'),
        table_name='access_policies'
    )
    op.drop_table('access_policies')
