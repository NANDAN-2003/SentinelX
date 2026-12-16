"""Incident Management, Chronological Timeline, and Explainable Correlation tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Dict

from fastapi.testclient import TestClient

from tests.conftest import auth_headers


def test_incident_lifecycle_evidence_links_and_timeline(
    client: TestClient, seeded_users: Dict[str, str]
) -> None:
    eng_headers = auth_headers(client, "eng_user", seeded_users["engineer"])
    analyst_headers = auth_headers(client, "analyst_user", seeded_users["analyst"])
    viewer_headers = auth_headers(client, "viewer_user", seeded_users["viewer"])

    assert client.post("/api/v1/detections/sync-repo", headers=eng_headers).status_code == 200
    assert client.post("/api/v1/mitre/sync", headers=eng_headers).status_code == 200

    t0 = datetime(2026, 12, 10, 9, 0, 0, tzinfo=timezone.utc)
    t_ing = t0 + timedelta(seconds=12)

    # Create from Splunk alert: one event has _time/_indextime, second omits them
    alert_req = {
        "alert_name": "SentinelX - Windows Brute Force Detection",
        "detection_id": "SENTINELX-WIN-001",
        "severity": "high",
        "host": "DESKTOP-01LOC5F",
        "user": "sentinelx_test",
        "source_ip": "10.0.0.50",
        "splunk_sid": "sid-alert-999",
        "sample_events": [
            {
                "_time": t0.isoformat(),
                "_indextime": str(t_ing.timestamp()),
                "source": "WinEventLog:Security",
                "host": "DESKTOP-01LOC5F",
                "target_user": "sentinelx_test",
                "src_ip": "10.0.0.50",
            },
            {
                "source": "WinEventLog:Security",
                "host": "DESKTOP-01LOC5F",
                "target_user": "sentinelx_test",
            },
        ],
    }
    created = client.post(
        "/api/v1/incidents/from-splunk-alert", json=alert_req, headers=analyst_headers
    )
    assert created.status_code == 201
    inc = created.json()
    inc_id = inc["incident_id"]
    assert inc["status"] == "new"
    assert "SENTINELX-WIN-001" in inc["linked_detection_ids"]
    assert any("T1110" in m for m in inc["mitre_mappings"])
    assert len(inc["events"]) == 2
    assert inc["events"][0]["telemetry_timestamp"] is not None
    assert inc["events"][0]["ingestion_timestamp"] is not None
    assert inc["events"][1]["telemetry_timestamp"] is None
    assert inc["events"][1]["ingestion_timestamp"] is None

    # Viewer cannot mutate incident
    assert (
        client.patch(
            f"/api/v1/incidents/{inc_id}/status",
            json={"status": "investigating"},
            headers=viewer_headers,
        ).status_code
        == 403
    )

    # Status transition + note + evidence
    upd = client.patch(
        f"/api/v1/incidents/{inc_id}/status",
        json={"status": "investigating", "decision_note": "Reviewing 4625 logons"},
        headers=analyst_headers,
    )
    assert upd.status_code == 200
    assert upd.json()["status"] == "investigating"

    note = client.post(
        f"/api/v1/incidents/{inc_id}/notes",
        json={"note_type": "investigation", "content": "Confirmed lab test account."},
        headers=analyst_headers,
    )
    assert note.status_code == 201

    evid = client.post(
        f"/api/v1/incidents/{inc_id}/evidence",
        json={
            "title": "Event 4625 Raw Excerpt",
            "evidence_type": "log_excerpt",
            "reference_value": "EventCode=4625 TargetUserName=SentinelX_Test",
            "is_simulated": False,
        },
        headers=analyst_headers,
    )
    assert evid.status_code == 201

    # Timeline preserves distinct timestamps & chronological order
    tl_asc = client.get(
        f"/api/v1/incidents/{inc_id}/timeline",
        params={"sort_order": "asc"},
        headers=viewer_headers,
    )
    assert tl_asc.status_code == 200
    items = tl_asc.json()
    assert len(items) >= 5
    assert items[0]["entry_type"] == "telemetry_event"
    assert items[0]["timestamp_source"] == "telemetry"
    assert items[0]["telemetry_timestamp"] is not None
    assert items[0]["ingestion_timestamp"] is not None
    assert any(
        i["entry_type"] == "telemetry_event" and i["telemetry_timestamp"] is None for i in items
    )

    # Filtered timeline
    only_notes = client.get(
        f"/api/v1/incidents/{inc_id}/timeline",
        params={"entry_type": "note"},
        headers=viewer_headers,
    )
    assert only_notes.status_code == 200
    assert all(i["entry_type"] == "note" for i in only_notes.json())


def test_explainable_correlation_rejects_ip_only_by_default(
    client: TestClient, seeded_users: Dict[str, str]
) -> None:
    analyst_headers = auth_headers(client, "analyst_user", seeded_users["analyst"])
    now = datetime.now(timezone.utc)

    # Two incidents sharing ONLY source_ip -> must NOT be correlated by default
    client.post(
        "/api/v1/incidents",
        json={
            "title": "Inc IP-Only A",
            "severity": "medium",
            "host": "HOST-ALPHA",
            "user": "alice",
            "source_ip": "198.51.100.10",
            "events": [
                {
                    "event_source": "Firewall",
                    "host": "HOST-ALPHA",
                    "user": "alice",
                    "source_ip": "198.51.100.10",
                    "telemetry_timestamp": now.isoformat(),
                }
            ],
        },
        headers=analyst_headers,
    )
    client.post(
        "/api/v1/incidents",
        json={
            "title": "Inc IP-Only B",
            "severity": "medium",
            "host": "HOST-BETA",
            "user": "bob",
            "source_ip": "198.51.100.10",
            "events": [
                {
                    "event_source": "Proxy",
                    "host": "HOST-BETA",
                    "user": "bob",
                    "source_ip": "198.51.100.10",
                    "telemetry_timestamp": (now + timedelta(minutes=5)).isoformat(),
                }
            ],
        },
        headers=analyst_headers,
    )

    ip_only_blocked = client.post(
        "/api/v1/correlations/run",
        json={
            "fields": ["host", "user", "source_ip"],
            "time_window_minutes": 60,
            "min_shared_fields": 1,
            "allow_ip_only_correlation": False,
        },
        headers=analyst_headers,
    )
    assert ip_only_blocked.status_code == 200
    assert ip_only_blocked.json() == []

    # Now add a third incident sharing host=HOST-ALPHA AND user=alice within time window
    client.post(
        "/api/v1/incidents",
        json={
            "title": "Inc Multi-Signal C",
            "severity": "high",
            "host": "HOST-ALPHA",
            "user": "alice",
            "source_ip": "10.0.0.99",
            "events": [
                {
                    "event_source": "Sysmon",
                    "host": "HOST-ALPHA",
                    "user": "alice",
                    "process": "powershell.exe",
                    "telemetry_timestamp": (now + timedelta(minutes=10)).isoformat(),
                }
            ],
        },
        headers=analyst_headers,
    )

    corr = client.post(
        "/api/v1/correlations/run",
        json={
            "fields": ["host", "user", "source_ip"],
            "time_window_minutes": 60,
            "min_shared_fields": 2,
        },
        headers=analyst_headers,
    )
    assert corr.status_code == 200
    groups = corr.json()
    assert len(groups) == 1
    grp = groups[0]
    assert grp["matched_fields"] == ["host", "user"]
    assert grp["matched_entities"]["host"] == ["host-alpha"]
    assert grp["matched_entities"]["user"] == ["alice"]
    assert grp["confidence"] == "medium"
    assert len(grp["incident_ids"]) == 2
    assert "host, user" in grp["explanation"]

    # Re-running correlation with identical parameters deduplicates groups
    corr_again = client.post(
        "/api/v1/correlations/run",
        json={
            "fields": ["host", "user", "source_ip"],
            "time_window_minutes": 60,
            "min_shared_fields": 2,
        },
        headers=analyst_headers,
    )
    assert corr_again.status_code == 200
    assert corr_again.json()[0]["correlation_id"] == grp["correlation_id"]
    all_groups = client.get("/api/v1/correlations", headers=analyst_headers).json()
    assert len(all_groups) == 1
