"""Phase 3 detection validation tables: detection_test_cases and detection_test_runs.

Revision ID: 0002_phase3_validation
Revises: 0001_phase1_core
Create Date: 2026-12-10
"""

from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0002_phase3_validation"
down_revision: Union[str, None] = "0001_phase1_core"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "detection_test_cases",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("test_id", sa.String(length=64), nullable=False),
        sa.Column("detection_id", sa.String(length=64), nullable=False),
        sa.Column("test_type", sa.String(length=24), nullable=False),
        sa.Column("scenario_description", sa.Text(), nullable=False),
        sa.Column("prerequisites", sa.Text(), nullable=False),
        sa.Column("prerequisite_spl", sa.Text(), nullable=True),
        sa.Column("min_prerequisite_events", sa.Integer(), nullable=False),
        sa.Column("expected_behavior", sa.Text(), nullable=False),
        sa.Column("expected_alert_outcome", sa.String(length=24), nullable=False),
        sa.Column("min_matches", sa.Integer(), nullable=False),
        sa.Column("max_matches", sa.Integer(), nullable=True),
        sa.Column("expected_severity", sa.String(length=20), nullable=True),
        sa.Column("expected_fields_json", sa.Text(), nullable=False),
        sa.Column("earliest_time", sa.String(length=64), nullable=False),
        sa.Column("latest_time", sa.String(length=64), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_by", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["detection_id"], ["detections.detection_id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("test_id"),
    )
    op.create_index(
        "ix_detection_test_cases_detection_id",
        "detection_test_cases",
        ["detection_id"],
        unique=False,
    )
    op.create_index(
        "ix_detection_test_cases_test_id", "detection_test_cases", ["test_id"], unique=True
    )
    op.create_index(
        "ix_detection_test_cases_test_type", "detection_test_cases", ["test_type"], unique=False
    )

    op.create_table(
        "detection_test_runs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("run_id", sa.String(length=64), nullable=False),
        sa.Column("test_case_pk", sa.Integer(), nullable=False),
        sa.Column("test_id", sa.String(length=64), nullable=False),
        sa.Column("detection_id", sa.String(length=64), nullable=False),
        sa.Column("detection_version", sa.Integer(), nullable=False),
        sa.Column("test_type", sa.String(length=24), nullable=False),
        sa.Column("expected_alert_outcome", sa.String(length=24), nullable=False),
        sa.Column("observed_alert_outcome", sa.String(length=24), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("actual_behavior", sa.Text(), nullable=False),
        sa.Column("failure_reason", sa.Text(), nullable=True),
        sa.Column("evidence_json", sa.Text(), nullable=False),
        sa.Column("matched_count", sa.Integer(), nullable=False),
        sa.Column("duration_ms", sa.Float(), nullable=False),
        sa.Column("detection_latency_seconds", sa.Float(), nullable=True),
        sa.Column("splunk_sid", sa.String(length=128), nullable=True),
        sa.Column("executed_by", sa.String(length=64), nullable=False),
        sa.Column("executed_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["test_case_pk"], ["detection_test_cases.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("run_id"),
    )
    op.create_index(
        "ix_detection_test_runs_detection_id",
        "detection_test_runs",
        ["detection_id"],
        unique=False,
    )
    op.create_index(
        "ix_detection_test_runs_executed_at",
        "detection_test_runs",
        ["executed_at"],
        unique=False,
    )
    op.create_index("ix_detection_test_runs_run_id", "detection_test_runs", ["run_id"], unique=True)
    op.create_index("ix_detection_test_runs_status", "detection_test_runs", ["status"], unique=False)
    op.create_index(
        "ix_detection_test_runs_test_case_pk",
        "detection_test_runs",
        ["test_case_pk"],
        unique=False,
    )
    op.create_index("ix_detection_test_runs_test_id", "detection_test_runs", ["test_id"], unique=False)


def downgrade() -> None:
    op.drop_table("detection_test_runs")
    op.drop_table("detection_test_cases")
