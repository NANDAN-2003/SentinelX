"""Alembic database migration verification tests."""

from __future__ import annotations

from pathlib import Path

from alembic.config import Config
from sqlalchemy import create_engine, inspect

from alembic import command


def test_alembic_upgrade_creates_expected_tables(tmp_path: Path) -> None:
    backend_dir = Path(__file__).resolve().parents[1]
    db_file = tmp_path / "alembic_test.db"

    cfg = Config(str(backend_dir / "alembic.ini"))
    cfg.set_main_option("script_location", str(backend_dir / "alembic"))
    cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_file.as_posix()}")

    command.upgrade(cfg, "head")

    engine = create_engine(f"sqlite:///{db_file.as_posix()}")
    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    engine.dispose()

    assert {
        "users",
        "detections",
        "detection_versions",
        "mitre_mappings",
        "audit_logs",
        "detection_test_cases",
        "detection_test_runs",
        "simulation_scenarios",
        "simulation_runs",
        "incidents",
        "incident_events",
        "incident_notes",
        "incident_evidence",
        "correlation_groups",
        "response_simulations",
        "revoked_tokens",
    }.issubset(tables)
