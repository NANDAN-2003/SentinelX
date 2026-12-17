"""Phase 6 tests: Approval-Gated Response Simulator, Dashboard API, and Security Controls."""

from __future__ import annotations

from typing import Dict

import httpx
from fastapi.testclient import TestClient

from app.api.v1.splunk import get_splunk_client
from app.core.config import Settings, get_settings
from app.core.rate_limit import login_rate_limiter, reset_rate_limiters
from app.integrations.splunk.client import SplunkClient
from tests.conftest import auth_headers


def test_response_simulator_requires_dual_control_approval(
    client: TestClient, seeded_users: Dict[str, str]
) -> None:
    analyst_headers = auth_headers(client, "analyst_user", seeded_users["analyst"])
    admin_headers = auth_headers(client, "admin_user", seeded_users["admin"])
    viewer_headers = auth_headers(client, "viewer_user", seeded_users["viewer"])

    inc = client.post(
        "/api/v1/incidents",
        json={
            "title": "Brute force on DESKTOP-01LOC5F",
            "severity": "high",
            "host": "DESKTOP-01LOC5F",
            "user": "sentinelx_test",
        },
        headers=analyst_headers,
    ).json()
    inc_id = inc["incident_id"]

    # Viewer cannot request simulated response
    assert (
        client.post(
            "/api/v1/responses/request",
            json={
                "incident_id": inc_id,
                "action_type": "simulated_account_lock",
                "target_identifier": "sentinelx_test",
                "reason": "Contain repeated failed logins",
            },
            headers=viewer_headers,
        ).status_code
        == 403
    )

    # Analyst requests simulated account lock -> pending_approval
    req_resp = client.post(
        "/api/v1/responses/request",
        json={
            "incident_id": inc_id,
            "action_type": "simulated_account_lock",
            "target_identifier": "sentinelx_test",
            "reason": "Contain repeated failed logins",
        },
        headers=analyst_headers,
    )
    assert req_resp.status_code == 201
    action = req_resp.json()
    action_id = action["action_id"]
    assert action["approval_status"] == "pending_approval"
    assert action["execution_status"] == "not_executed"
    assert action["is_simulated"] is True

    # Cannot execute before approval
    assert (
        client.post(f"/api/v1/responses/{action_id}/execute", headers=analyst_headers).status_code
        == 409
    )

    # Analyst cannot approve
    assert (
        client.post(
            f"/api/v1/responses/{action_id}/approve", json={}, headers=analyst_headers
        ).status_code
        == 403
    )

    # Admin approves analyst's request
    approved = client.post(
        f"/api/v1/responses/{action_id}/approve",
        json={"notes": "Approved for simulation"},
        headers=admin_headers,
    )
    assert approved.status_code == 200
    assert approved.json()["approval_status"] == "approved"
    assert approved.json()["approved_by"] == "admin_user"

    # Execute approved simulation
    executed = client.post(f"/api/v1/responses/{action_id}/execute", headers=analyst_headers)
    assert executed.status_code == 200
    ex_body = executed.json()
    assert ex_body["execution_status"] == "simulated_executed"
    assert ex_body["is_simulated"] is True
    assert "SIMULATION ONLY" in ex_body["simulated_outcome_message"]

    # Admin cannot self-approve own request (dual-control)
    self_req = client.post(
        "/api/v1/responses/request",
        json={
            "incident_id": inc_id,
            "action_type": "simulated_host_isolation",
            "target_identifier": "DESKTOP-01LOC5F",
            "reason": "Test dual control",
        },
        headers=admin_headers,
    ).json()
    self_approve = client.post(
        f"/api/v1/responses/{self_req['action_id']}/approve",
        json={},
        headers=admin_headers,
    )
    assert self_approve.status_code == 403

    # Rejected action cannot execute
    rejected = client.post(
        f"/api/v1/responses/{self_req['action_id']}/reject",
        json={"notes": "Unnecessary isolation"},
        headers=admin_headers,
    )
    assert rejected.status_code == 200
    assert rejected.json()["approval_status"] == "rejected"
    assert rejected.json()["execution_status"] == "blocked"
    assert (
        client.post(
            f"/api/v1/responses/{self_req['action_id']}/execute", headers=admin_headers
        ).status_code
        == 409
    )


def test_dashboard_real_metrics_and_demo_separation(
    client: TestClient, seeded_users: Dict[str, str]
) -> None:
    eng_headers = auth_headers(client, "eng_user", seeded_users["engineer"])
    analyst_headers = auth_headers(client, "analyst_user", seeded_users["analyst"])

    # Mock unreachable Splunk so dashboard still succeeds cleanly with real DB counts
    mock_splunk = SplunkClient(
        settings=Settings(
            _env_file=None,  # type: ignore[call-arg]
            app_env="testing",
            jwt_secret_key="pytest-secret-key-with-sufficient-entropy-0987654321",
            splunk_base_url="https://splunk.lab.local:8089",
            splunk_token="secret-dash-token",
        ),
        transport=httpx.MockTransport(
            lambda req: (_ for _ in ()).throw(httpx.ConnectError("down", request=req))
        ),
    )
    client.app.dependency_overrides[get_splunk_client] = lambda: mock_splunk  # type: ignore[attr-defined]

    empty = client.get("/api/v1/dashboard/summary", headers=analyst_headers)
    assert empty.status_code == 200
    e_body = empty.json()
    assert e_body["is_demo_mode"] is False
    assert e_body["total_detections"] == 0
    assert e_body["open_incidents"] == 0
    assert e_body["splunk_health"]["status"] == "unreachable"
    assert "secret-dash-token" not in empty.text

    # Populate real detection + incident
    assert client.post("/api/v1/detections/sync-repo", headers=eng_headers).status_code == 200
    client.post(
        "/api/v1/incidents",
        json={"title": "Real Incident", "severity": "high"},
        headers=analyst_headers,
    )

    populated = client.get("/api/v1/dashboard/summary", headers=analyst_headers)
    assert populated.status_code == 200
    p_body = populated.json()
    assert p_body["total_detections"] >= 1
    assert p_body["enabled_detections"] >= 1
    assert p_body["open_incidents"] == 1
    assert p_body["incident_severity_distribution"]["high"] == 1

    demo = client.get("/api/v1/dashboard/demo", headers=analyst_headers)
    assert demo.status_code == 200
    assert demo.json()["is_demo_mode"] is True


def test_login_rate_limiting_and_sqli_parameterization(
    client: TestClient, seeded_users: Dict[str, str]
) -> None:
    # Verify SQL injection string in search query returns empty list cleanly without SQL errors
    analyst_headers = auth_headers(client, "analyst_user", seeded_users["analyst"])
    sqli = client.get(
        "/api/v1/detections",
        params={"search": "' OR '1'='1; DROP TABLE detections; --"},
        headers=analyst_headers,
    )
    assert sqli.status_code == 200
    assert sqli.json() == []

    # Verify login rate limit triggers HTTP 429
    login_rate_limiter.reset()
    hit_429 = False
    for _ in range(25):
        resp = client.post(
            "/api/v1/auth/login",
            json={"username": "analyst_user", "password": "WrongPassword!999"},
        )
        if resp.status_code == 429:
            hit_429 = True
            break
    assert hit_429 is True


def test_heavy_endpoint_rate_limiting_for_splunk_validation_and_simulation(
    client: TestClient, seeded_users: Dict[str, str]
) -> None:
    eng_headers = auth_headers(client, "eng_user", seeded_users["engineer"])
    analyst_headers = auth_headers(client, "analyst_user", seeded_users["analyst"])

    assert client.post("/api/v1/detections/sync-repo", headers=eng_headers).status_code == 200
    assert client.post("/api/v1/validations/seed-defaults", headers=eng_headers).status_code == 200
    assert client.post("/api/v1/simulations/seed-defaults", headers=eng_headers).status_code == 200

    tight_settings = client.app.dependency_overrides[get_settings]()  # type: ignore[attr-defined]
    tight_settings = tight_settings.model_copy(
        update={
            "splunk_base_url": "https://splunk.lab.local:8089",
            "splunk_token": "rate-limit-test-token",
            "rate_limit_splunk_max_requests": 2,
            "rate_limit_validation_max_requests": 2,
            "rate_limit_simulation_max_requests": 2,
        }
    )
    client.app.dependency_overrides[get_settings] = lambda: tight_settings  # type: ignore[attr-defined]

    def splunk_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/services/data/indexes":
            return httpx.Response(200, json={"entry": [{"name": "main", "content": {}}]})
        if request.url.path == "/services/search/jobs" and request.method == "POST":
            return httpx.Response(201, json={"sid": "sid-rl-1"})
        if request.url.path == "/services/search/jobs/sid-rl-1":
            return httpx.Response(
                200, json={"entry": [{"content": {"isDone": True, "resultCount": 0}}]}
            )
        if request.url.path == "/services/search/jobs/sid-rl-1/results":
            return httpx.Response(200, json={"results": []})
        return httpx.Response(404)

    mock_splunk = SplunkClient(
        settings=tight_settings,
        transport=httpx.MockTransport(splunk_handler),
        poll_interval_seconds=0.0,
    )
    client.app.dependency_overrides[get_splunk_client] = lambda: mock_splunk  # type: ignore[attr-defined]
    reset_rate_limiters()

    # Splunk endpoint allows 2, rejects 3rd with 429
    assert client.get("/api/v1/splunk/indexes", headers=analyst_headers).status_code == 200
    assert client.get("/api/v1/splunk/indexes", headers=analyst_headers).status_code == 200
    splunk_429 = client.get("/api/v1/splunk/indexes", headers=analyst_headers)
    assert splunk_429.status_code == 429

    # Validation execution allows 2, rejects 3rd with 429
    assert (
        client.post(
            "/api/v1/validations/cases/TEST-WIN-001-POS/run", json={}, headers=analyst_headers
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/api/v1/validations/cases/TEST-WIN-001-POS/run", json={}, headers=analyst_headers
        ).status_code
        == 200
    )
    val_429 = client.post(
        "/api/v1/validations/cases/TEST-WIN-001-POS/run", json={}, headers=analyst_headers
    )
    assert val_429.status_code == 429

    # Simulation execution allows 2, rejects 3rd with 429
    sim_body = {"execution_mode": "synthetic_preview", "confirm_execution": True}
    assert (
        client.post(
            "/api/v1/simulations/scenarios/SIM-WIN-4625/run",
            json=sim_body,
            headers=analyst_headers,
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/api/v1/simulations/scenarios/SIM-WIN-4625/run",
            json=sim_body,
            headers=analyst_headers,
        ).status_code
        == 200
    )
    sim_429 = client.post(
        "/api/v1/simulations/scenarios/SIM-WIN-4625/run",
        json=sim_body,
        headers=analyst_headers,
    )
    assert sim_429.status_code == 429
