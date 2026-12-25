"""add pending_event_count to sensor_health

Revision ID: 4906fcce2709
Revises: 1d6924851147
Create Date: 2026-12-25 12:52:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '4906fcce2709'
down_revision: Union[str, Sequence[str], None] = '1d6924851147'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Add nullable pending_event_count column with non-negative check constraint."""
    op.add_column(
        'sensor_health',
        sa.Column('pending_event_count', sa.Integer(), nullable=True),
    )
    op.create_check_constraint(
        'ck_sensor_health_pending_events_non_negative',
        'sensor_health',
        'pending_event_count IS NULL OR pending_event_count >= 0',
    )


def downgrade() -> None:
    """Remove pending_event_count column and its check constraint."""
    op.drop_constraint(
        'ck_sensor_health_pending_events_non_negative',
        'sensor_health',
        type_='check',
    )
    op.drop_column('sensor_health', 'pending_event_count')
