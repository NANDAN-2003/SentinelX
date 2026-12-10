"""Phase 6 response simulations table.

Revision ID: 0005_phase6_responses
Revises: 0004_phase5_incidents
Create Date: 2026-12-10
"""

from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0005_phase6_responses"
down_revision: Union[str, None] = "0004_phase5_incidents"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "response_simulations",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("action_id", sa.String(length=64), nullable=False),
        sa.Column("incident_id", sa.String(length=64), nullable=False),
        sa.Column("action_type", sa.String(length=64), nullable=False),
        sa.Column("target_identifier", sa.String(length=255), nullable=False),
        sa.Column("requesting_analyst", sa.String(length=64), nullable=False),
        sa.Column("approval_status", sa.String(length=24), nullable=False),
        sa.Column("approved_by", sa.String(length=64), nullable=True),
        sa.Column("approval_notes", sa.Text(), nullable=False),
        sa.Column("execution_status", sa.String(length=32), nullable=False),
        sa.Column("is_simulated", sa.Boolean(), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("simulated_outcome_message", sa.Text(), nullable=False),
        sa.Column("audit_record_ref", sa.String(length=128), nullable=False),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("executed_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.incident_id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("action_id"),
    )
    op.create_index(
        "ix_response_simulations_action_id", "response_simulations", ["action_id"], unique=True
    )
    op.create_index(
        "ix_response_simulations_action_type",
        "response_simulations",
        ["action_type"],
        unique=False,
    )
    op.create_index(
        "ix_response_simulations_approval_status",
        "response_simulations",
        ["approval_status"],
        unique=False,
    )
    op.create_index(
        "ix_response_simulations_execution_status",
        "response_simulations",
        ["execution_status"],
        unique=False,
    )
    op.create_index(
        "ix_response_simulations_incident_id",
        "response_simulations",
        ["incident_id"],
        unique=False,
    )
    op.create_index(
        "ix_response_simulations_requested_at",
        "response_simulations",
        ["requested_at"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_table("response_simulations")
