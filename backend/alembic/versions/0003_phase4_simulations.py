"""Phase 4 controlled security simulation tables.

Revision ID: 0003_phase4_simulations
Revises: 0002_phase3_validation
Create Date: 2026-12-10
"""

from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0003_phase4_simulations"
down_revision: Union[str, None] = "0002_phase3_validation"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "simulation_scenarios",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("scenario_id", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("platform", sa.String(length=64), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("safety_notes", sa.Text(), nullable=False),
        sa.Column("harmless_command_preview", sa.Text(), nullable=False),
        sa.Column("mitre_technique", sa.String(length=120), nullable=False),
        sa.Column("linked_detection_id", sa.String(length=64), nullable=True),
        sa.Column("linked_test_id", sa.String(length=64), nullable=True),
        sa.Column("event_template_json", sa.Text(), nullable=False),
        sa.Column("default_event_count", sa.Integer(), nullable=False),
        sa.Column("requires_external_confirmation", sa.Boolean(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["linked_detection_id"], ["detections.detection_id"], ondelete="SET NULL"
        ),
        sa.ForeignKeyConstraint(
            ["linked_test_id"], ["detection_test_cases.test_id"], ondelete="SET NULL"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("scenario_id"),
    )
    op.create_index(
        "ix_simulation_scenarios_category", "simulation_scenarios", ["category"], unique=False
    )
    op.create_index(
        "ix_simulation_scenarios_platform", "simulation_scenarios", ["platform"], unique=False
    )
    op.create_index(
        "ix_simulation_scenarios_scenario_id",
        "simulation_scenarios",
        ["scenario_id"],
        unique=True,
    )

    op.create_table(
        "simulation_runs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("run_id", sa.String(length=64), nullable=False),
        sa.Column("scenario_pk", sa.Integer(), nullable=False),
        sa.Column("scenario_id", sa.String(length=64), nullable=False),
        sa.Column("execution_mode", sa.String(length=32), nullable=False),
        sa.Column("target_environment", sa.String(length=128), nullable=False),
        sa.Column("is_simulated", sa.Boolean(), nullable=False),
        sa.Column("confirmation_acknowledged", sa.Boolean(), nullable=False),
        sa.Column("external_target_confirmed", sa.Boolean(), nullable=False),
        sa.Column("event_count", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("generated_events_json", sa.Text(), nullable=False),
        sa.Column("linked_detection_id", sa.String(length=64), nullable=True),
        sa.Column("linked_test_id", sa.String(length=64), nullable=True),
        sa.Column("linked_validation_run_id", sa.String(length=64), nullable=True),
        sa.Column("notes", sa.Text(), nullable=False),
        sa.Column("executed_by", sa.String(length=64), nullable=False),
        sa.Column("executed_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["linked_validation_run_id"], ["detection_test_runs.run_id"], ondelete="SET NULL"
        ),
        sa.ForeignKeyConstraint(
            ["scenario_pk"], ["simulation_scenarios.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("run_id"),
    )
    op.create_index("ix_simulation_runs_executed_at", "simulation_runs", ["executed_at"], unique=False)
    op.create_index("ix_simulation_runs_run_id", "simulation_runs", ["run_id"], unique=True)
    op.create_index("ix_simulation_runs_scenario_id", "simulation_runs", ["scenario_id"], unique=False)
    op.create_index("ix_simulation_runs_scenario_pk", "simulation_runs", ["scenario_pk"], unique=False)
    op.create_index("ix_simulation_runs_status", "simulation_runs", ["status"], unique=False)


def downgrade() -> None:
    op.drop_table("simulation_runs")
    op.drop_table("simulation_scenarios")
