"""MITRE ATT&CK validation, coverage, and canonical repository sync tests."""

from __future__ import annotations

from pathlib import Path
from typing import Dict

from fastapi.testclient import TestClient

from tests.conftest import auth_headers


def test_repo_sync_imports_canonical_detection_and_mitre_without_modifying_files(
    client: TestClient, seeded_users: Dict[str, str]
) -> None:
    eng_headers = auth_headers(client, "eng_user", seeded_users["engineer"])
    spl_path = (
        Path(__file__).resolve().parents[2]
        / "detections"
        / "windows"
        / "failed-login-bruteforce.spl"
    )
    original_bytes = spl_path.read_bytes()
    original_spl = spl_path.read_text(encoding="utf-8-sig").strip()

    # Sync MITRE CSV first before detections exist: coverage must remain 0 until detection exists
    mitre_sync = client.post("/api/v1/mitre/sync", headers=eng_headers)
    assert mitre_sync.status_code == 200
    assert mitre_sync.json()["rows_upserted"] >= 1

    cov_before = client.get("/api/v1/mitre/coverage", headers=eng_headers)
    assert cov_before.status_code == 200
    assert cov_before.json()["covered_techniques_count"] == 0

    # Sync repository artifacts
    repo_sync = client.post("/api/v1/detections/sync-repo", headers=eng_headers)
    assert repo_sync.status_code == 200
    assert repo_sync.json()["detections_imported"] >= 8

    # Verify SENTINELX-WIN-001 exists and matches original SPL
    det = client.get("/api/v1/detections/SENTINELX-WIN-001", headers=eng_headers)
    assert det.status_code == 200
    det_body = det.json()
    assert det_body["spl_query"] == original_spl
    assert det_body["platform"] == "Windows"

    # Verify newly added Windows and Linux rules also synced
    for det_id in (
        "SENTINELX-WIN-002",
        "SENTINELX-WIN-003",
        "SENTINELX-WIN-004",
        "SENTINELX-WIN-005",
        "SENTINELX-WIN-006",
        "SENTINELX-LIN-001",
        "SENTINELX-LIN-002",
    ):
        assert client.get(f"/api/v1/detections/{det_id}", headers=eng_headers).status_code == 200

    # Validate SENTINELX-WIN-001 configuration (valid=True, warns on index=*)
    val = client.post("/api/v1/detections/SENTINELX-WIN-001/validate", headers=eng_headers)
    assert val.status_code == 200
    assert val.json()["valid"] is True
    assert any("index=*" in w for w in val.json()["warnings"])

    # Coverage includes T1110.001, T1059.001, T1136.001, T1070.001, T1053.005, T1548.003
    cov_after = client.get("/api/v1/mitre/coverage", headers=eng_headers)
    assert cov_after.status_code == 200
    cov_body = cov_after.json()
    assert cov_body["covered_techniques_count"] >= 6
    assert any("SENTINELX-WIN-001" in item["detection_ids"] for item in cov_body["items"])
    assert any("SENTINELX-WIN-004" in item["detection_ids"] for item in cov_body["items"])
    assert any("SENTINELX-LIN-002" in item["detection_ids"] for item in cov_body["items"])

    # Confirm source .spl file on disk was not modified
    assert spl_path.read_bytes() == original_bytes
