"""Detection Validation Engine unit, API, and outcome-taxonomy tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List

import httpx
from fastapi.testclient import TestClient

from app.api.v1.splunk import get_splunk_client
from app.core.config import Settings
from app.integrations.splunk.client import SplunkClient
from tests.conftest import auth_headers


def _splunk_settings() -> Settings:
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        app_env="testing",
        jwt_secret_key="pytest-secret-key-with-sufficient-entropy-0987654321",
        splunk_base_url="https://splunk.lab.local:8089",
        splunk_auth_method="token",
        splunk_token="validation-test-token",
        splunk_verify_tls=True,
        splunk_default_index="main",
        splunk_request_timeout_seconds=10,
    )


def _mock_search_sequence(
    responses: List[Dict[str, Any]],
) -> Callable[[httpx.Request], httpx.Response]:
    """Build a MockTransport handler returning sequential search job results."""
    state = {"job_idx": -1, "sid_map": {}}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/services/search/jobs" and request.method == "POST":
            state["job_idx"] += 1
            idx = min(state["job_idx"], len(responses) - 1)
            item = responses[idx]
            if item.get("error_status"):
                return httpx.Response(
                    item["error_status"],
                    json={"messages": [{"text": item.get("error_text", "Error")}]},
                )
            sid = f"sid-val-{idx}"
            state["sid_map"][sid] = item
            return httpx.Response(201, json={"sid": sid})

        if request.url.path.startswith("/services/search/jobs/sid-val-"):
            parts = request.url.path.split("/")
            sid = parts[4]
            item = state["sid_map"][sid]
            if len(parts) == 5:
                return httpx.Response(
                    200,
                    json={
                        "entry": [
                            {
                                "content": {
                                    "isDone": True,
                                    "isFailed": False,
                                    "scanCount": item.get("scan_count", 10),
                                    "eventCount": item.get("event_count", 5),
                                    "resultCount": len(item.get("results", [])),
                                    "runDuration": 0.25,
                                }
                            }
                        ]
                    },
                )
            if len(parts) == 6 and parts[5] == "results":
                return httpx.Response(200, json={"results": item.get("results", [])})
        return httpx.Response(404)

    return handler


def _set_mock(client: TestClient, handler: Callable[[httpx.Request], httpx.Response]) -> None:
    mock_splunk = SplunkClient(
        settings=_splunk_settings(),
        transport=httpx.MockTransport(handler),
        poll_interval_seconds=0.0,
    )
    client.app.dependency_overrides[get_splunk_client] = lambda: mock_splunk  # type: ignore[attr-defined]


def test_validation_outcomes_pass_fail_unavailable_unreachable_and_error(
    client: TestClient, seeded_users: Dict[str, str]
) -> None:
    eng_headers = auth_headers(client, "eng_user", seeded_users["engineer"])
    analyst_headers = auth_headers(client, "analyst_user", seeded_users["analyst"])
    viewer_headers = auth_headers(client, "viewer_user", seeded_users["viewer"])

    assert client.post("/api/v1/detections/sync-repo", headers=eng_headers).status_code == 200

    # Viewer cannot seed or run tests
    assert (
        client.post("/api/v1/validations/seed-defaults", headers=viewer_headers).status_code == 403
    )

    seed = client.post("/api/v1/validations/seed-defaults", headers=eng_headers)
    assert seed.status_code == 200
    assert seed.json()["created"] == 12

    # 1. Positive PASS with latency calculation
    recent_ts = (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat()
    _set_mock(
        client,
        _mock_search_sequence(
            [
                {"results": [{"count": "4"}]},
                {
                    "results": [
                        {
                            "_time": recent_ts,
                            "host": "DESKTOP-01LOC5F",
                            "target_user": "sentinelx_test",
                            "source_ip": "::1",
                            "failed_attempts": "4",
                            "severity": "high",
                        }
                    ]
                },
            ]
        ),
    )
    pos_pass = client.post(
        "/api/v1/validations/cases/TEST-WIN-001-POS/run", json={}, headers=analyst_headers
    )
    assert pos_pass.status_code == 200
    pos_body = pos_pass.json()
    assert pos_body["status"] == "PASS"
    assert pos_body["observed_alert_outcome"] == "triggered"
    assert pos_body["detection_latency_seconds"] is not None
    assert pos_body["detection_latency_seconds"] >= 0.0
    assert pos_body["evidence"].get("inline_earliest_detected") == "-5m"

    # 2. Positive FAIL (telemetry exists, search succeeds, but detection returns 0 results)
    _set_mock(
        client,
        _mock_search_sequence([{"results": [{"count": "4"}]}, {"results": []}]),
    )
    pos_fail = client.post(
        "/api/v1/validations/cases/TEST-WIN-001-POS/run", json={}, headers=analyst_headers
    )
    assert pos_fail.status_code == 200
    assert pos_fail.json()["status"] == "FAIL"
    assert pos_fail.json()["observed_alert_outcome"] == "not_triggered"

    # 3. Negative PASS (2 events present, detection returns 0 hits)
    _set_mock(
        client,
        _mock_search_sequence([{"results": [{"count": "2"}]}, {"results": []}]),
    )
    neg_pass = client.post(
        "/api/v1/validations/cases/TEST-WIN-001-NEG/run", json={}, headers=analyst_headers
    )
    assert neg_pass.status_code == 200
    assert neg_pass.json()["status"] == "PASS"
    assert neg_pass.json()["observed_alert_outcome"] == "not_triggered"

    # 4. Negative FAIL (false positive triggered)
    _set_mock(
        client,
        _mock_search_sequence(
            [{"results": [{"count": "2"}]}, {"results": [{"host": "DESKTOP-01LOC5F"}]}]
        ),
    )
    neg_fail = client.post(
        "/api/v1/validations/cases/TEST-WIN-001-NEG/run", json={}, headers=analyst_headers
    )
    assert neg_fail.status_code == 200
    assert neg_fail.json()["status"] == "FAIL"
    assert neg_fail.json()["observed_alert_outcome"] == "triggered"

    # 5. DATA_UNAVAILABLE (0 prerequisite events prevents false negative PASS)
    _set_mock(client, _mock_search_sequence([{"results": [{"count": "0"}]}]))
    data_unavail = client.post(
        "/api/v1/validations/cases/TEST-WIN-001-NEG/run", json={}, headers=analyst_headers
    )
    assert data_unavail.status_code == 200
    assert data_unavail.json()["status"] == "DATA_UNAVAILABLE"

    # 6. SPLUNK_UNREACHABLE
    def connect_fail(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Connection refused", request=request)

    _set_mock(client, connect_fail)
    unreachable = client.post(
        "/api/v1/validations/cases/TEST-WIN-001-POS/run", json={}, headers=analyst_headers
    )
    assert unreachable.status_code == 200
    assert unreachable.json()["status"] == "SPLUNK_UNREACHABLE"

    # 7. EXECUTION_ERROR (malformed SPL 400)
    _set_mock(
        client,
        _mock_search_sequence([{"error_status": 400, "error_text": "Malformed SPL"}]),
    )
    exec_err = client.post(
        "/api/v1/validations/cases/TEST-WIN-001-POS/run", json={}, headers=analyst_headers
    )
    assert exec_err.status_code == 200
    assert exec_err.json()["status"] == "EXECUTION_ERROR"

    # Summary & Markdown report check
    summary = client.get("/api/v1/validations/summary", headers=viewer_headers)
    assert summary.status_code == 200
    s_body = summary.json()
    assert s_body["total_test_cases"] == 12
    assert s_body["total_runs"] == 7
    assert s_body["pass_count"] == 2
    assert s_body["fail_count"] == 2
    assert s_body["data_unavailable_count"] == 1
    assert s_body["splunk_unreachable_count"] == 1
    assert s_body["execution_error_count"] == 1

    report = client.get(
        f"/api/v1/validations/runs/{pos_body['run_id']}/report", headers=viewer_headers
    )
    assert report.status_code == 200
    assert "TEST-WIN-001-POS" in report.text
    assert "**PASS**" in report.text


def test_unsafe_prerequisite_spl_is_rejected(
    client: TestClient, seeded_users: Dict[str, str]
) -> None:
    eng_headers = auth_headers(client, "eng_user", seeded_users["engineer"])
    assert client.post("/api/v1/detections/sync-repo", headers=eng_headers).status_code == 200

    bad_case = {
        "test_id": "TEST-UNSAFE-001",
        "detection_id": "SENTINELX-WIN-001",
        "test_type": "regression",
        "scenario_description": "Unsafe prerequisite SPL test",
        "prerequisite_spl": "index=main | delete",
        "expected_behavior": "Should be rejected",
        "expected_alert_outcome": "should_trigger",
    }
    resp = client.post("/api/v1/validations/cases", json=bad_case, headers=eng_headers)
    assert resp.status_code == 422


def test_win001_preflight_missing_user_field_returns_data_unavailable(
    client: TestClient, seeded_users: Dict[str, str]
) -> None:
    eng_headers = auth_headers(client, "eng_user", seeded_users["engineer"])
    analyst_headers = auth_headers(client, "analyst_user", seeded_users["analyst"])

    assert client.post("/api/v1/detections/sync-repo", headers=eng_headers).status_code == 200
    assert client.post("/api/v1/validations/seed-defaults", headers=eng_headers).status_code == 200

    _set_mock(
        client,
        _mock_search_sequence(
            [
                {
                    "results": [
                        {
                            "count": "5",
                            "user_field_count": "0",
                            "src_ip_field_count": "0",
                        }
                    ]
                }
            ]
        ),
    )
    resp = client.post(
        "/api/v1/validations/cases/TEST-WIN-001-POS/run",
        json={"earliest_time": "-24h"},
        headers=analyst_headers,
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "DATA_UNAVAILABLE"
    assert "user" in (body["failure_reason"] or "").lower()
    assert body["evidence"]["inline_earliest_detected"] == "-5m"
    assert body["evidence"]["prerequisite_field_counts"] == {"user": 0, "src_ip": 0}
    assert any("-5m" in w for w in body["evidence"].get("preflight_warnings", []))
