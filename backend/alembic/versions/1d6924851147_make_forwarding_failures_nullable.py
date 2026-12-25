"""make forwarding failures nullable

Revision ID: 1d6924851147
Revises: 1c1e75a8477f
Create Date: 2026-12-21 11:41:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '1d6924851147'
down_revision: Union[str, Sequence[str], None] = '1c1e75a8477f'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Distinguish unreported forwarding telemetry (NULL) from genuine zero failures."""
    op.drop_constraint('ck_sensor_health_failures_non_negative', 'sensor_health', type_='check')
    op.alter_column(
        'sensor_health',
        'consecutive_forwarding_failures',
        existing_type=sa.Integer(),
        nullable=True,
        server_default=None,
    )
    op.create_check_constraint(
        'ck_sensor_health_failures_non_negative',
        'sensor_health',
        'consecutive_forwarding_failures IS NULL OR consecutive_forwarding_failures >= 0',
    )
    # Clear legacy unverified defaults so sensors show "not yet reported" until they
    # genuinely submit forwarding telemetry via authenticated heartbeats.
    op.execute(
        sa.text(
            "UPDATE sensor_health "
            "SET consecutive_forwarding_failures = NULL, last_successful_forward_at = NULL"
        )
    )


def downgrade() -> None:
    """Restore non-null default 0 for consecutive_forwarding_failures."""
    op.execute(
        sa.text(
            "UPDATE sensor_health "
            "SET consecutive_forwarding_failures = 0 "
            "WHERE consecutive_forwarding_failures IS NULL"
        )
    )
    op.drop_constraint('ck_sensor_health_failures_non_negative', 'sensor_health', type_='check')
    op.alter_column(
        'sensor_health',
        'consecutive_forwarding_failures',
        existing_type=sa.Integer(),
        nullable=False,
        server_default=sa.text('0'),
    )
    op.create_check_constraint(
        'ck_sensor_health_failures_non_negative',
        'sensor_health',
        'consecutive_forwarding_failures >= 0',
    )
