"""Detection CRUD, versioning, safety validation, and import/export tests."""

from __future__ import annotations

import json
from typing import Dict

from fastapi.testclient import TestClient

from tests.conftest import auth_headers


def _sample_detection(detection_id: str = "SENTINELX-WIN-002") -> dict:
    return {
        "detection_id": detection_id,
        "name": "Suspicious PowerShell Encoded Command",
        "description": "Detects powershell.exe launched with -EncodedCommand.",
        "platform": "Windows",
        "category": "Execution",
        "spl_query": 'index=sysmon EventCode=1 Image="*\\powershell.exe" CommandLine="*-enc*"',
        "severity": "high",
        "mitre_tactic": "TA0002 - Execution",
        "mitre_technique": "T1059.001 - PowerShell",
        "author": "DetectionEngineer",
        "status": "enabled",
        "false_positive_considerations": "Admin automation scripts using encoded parameters.",
        "required_telemetry": "Sysmon Event ID 1",
        "known_limitations": "Does not inspect script block text.",
        "change_summary": "Initial rule creation",
    }


def test_detection_lifecycle_and_versioning(
    client: TestClient, seeded_users: Dict[str, str]
) -> None:
    eng_headers = auth_headers(client, "eng_user", seeded_users["engineer"])
    viewer_headers = auth_headers(client, "viewer_user", seeded_users["viewer"])

    # Viewer cannot create detections
    resp_viewer = client.post(
        "/api/v1/detections", json=_sample_detection(), headers=viewer_headers
    )
    assert resp_viewer.status_code == 403

    # Engineer creates detection
    create_resp = client.post("/api/v1/detections", json=_sample_detection(), headers=eng_headers)
    assert create_resp.status_code == 201
    created = create_resp.json()
    assert created["detection_id"] == "SENTINELX-WIN-002"
    assert created["version"] == 1

    # Update increments version and stores snapshot
    patch_resp = client.patch(
        "/api/v1/detections/SENTINELX-WIN-002",
        json={"severity": "critical", "change_summary": "Raised severity after tuning"},
        headers=eng_headers,
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["version"] == 2
    assert patch_resp.json()["severity"] == "critical"

    # Disable then enable
    dis = client.post("/api/v1/detections/SENTINELX-WIN-002/disable", headers=eng_headers)
    assert dis.status_code == 200
    assert dis.json()["status"] == "disabled"
    assert dis.json()["version"] == 3

    en = client.post("/api/v1/detections/SENTINELX-WIN-002/enable", headers=eng_headers)
    assert en.status_code == 200
    assert en.json()["status"] == "enabled"
    assert en.json()["version"] == 4

    versions = client.get("/api/v1/detections/SENTINELX-WIN-002/versions", headers=viewer_headers)
    assert versions.status_code == 200
    assert [v["version"] for v in versions.json()] == [4, 3, 2, 1]


def test_dangerous_spl_is_rejected_on_create(
    client: TestClient, seeded_users: Dict[str, str]
) -> None:
    eng_headers = auth_headers(client, "eng_user", seeded_users["engineer"])
    payload = _sample_detection("SENTINELX-BAD-001")
    payload["spl_query"] = "index=main | delete"

    resp = client.post("/api/v1/detections", json=payload, headers=eng_headers)
    assert resp.status_code == 422


def test_detection_export_and_safe_import(
    client: TestClient, seeded_users: Dict[str, str]
) -> None:
    eng_headers = auth_headers(client, "eng_user", seeded_users["engineer"])
    client.post("/api/v1/detections", json=_sample_detection(), headers=eng_headers)

    exported = client.get("/api/v1/detections/SENTINELX-WIN-002/export", headers=eng_headers)
    assert exported.status_code == 200
    exp_body = exported.json()
    assert exp_body["spl_filename"] == "sentinelx-win-002.spl"

    new_meta = exp_body["metadata"]
    new_meta["detection_id"] = "SENTINELX-WIN-003"
    new_meta["name"] = "Imported PowerShell Rule"

    imported = client.post(
        "/api/v1/detections/import",
        json={"format": "json", "content": json.dumps(new_meta), "overwrite": False},
        headers=eng_headers,
    )
    assert imported.status_code == 201
    assert imported.json()["detection_id"] == "SENTINELX-WIN-003"
    assert imported.json()["version"] == 1
