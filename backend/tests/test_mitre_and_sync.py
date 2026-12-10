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
    assert repo_sync.json()["detections_imported"] >= 3

    # Verify SENTINELX-WIN-001 exists and matches original SPL
    det = client.get("/api/v1/detections/SENTINELX-WIN-001", headers=eng_headers)
    assert det.status_code == 200
    det_body = det.json()
    assert det_body["spl_query"] == original_spl
    assert det_body["platform"] == "Windows"

    # Verify newly added Windows PowerShell and Linux SSH rules also synced
    win002 = client.get("/api/v1/detections/SENTINELX-WIN-002", headers=eng_headers)
    lin001 = client.get("/api/v1/detections/SENTINELX-LIN-001", headers=eng_headers)
    assert win002.status_code == 200
    assert lin001.status_code == 200

    # Validate SENTINELX-WIN-001 configuration (valid=True, warns on index=*)
    val = client.post("/api/v1/detections/SENTINELX-WIN-001/validate", headers=eng_headers)
    assert val.status_code == 200
    assert val.json()["valid"] is True
    assert any("index=*" in w for w in val.json()["warnings"])

    # Coverage now includes T1110.001 and T1059.001 backed by synced detections
    cov_after = client.get("/api/v1/mitre/coverage", headers=eng_headers)
    assert cov_after.status_code == 200
    cov_body = cov_after.json()
    assert cov_body["covered_techniques_count"] >= 2
    assert any("SENTINELX-WIN-001" in item["detection_ids"] for item in cov_body["items"])
    assert any("SENTINELX-WIN-002" in item["detection_ids"] for item in cov_body["items"])

    # Confirm source .spl file on disk was not modified
    assert spl_path.read_bytes() == original_bytes
