"""Controlled Security Simulation safety gate, HEC replay, and validation linking tests."""

from __future__ import annotations

import json
from typing import Any, Dict, List

import httpx
from fastapi.testclient import TestClient

from app.api.v1.simulations import get_hec_client
from app.api.v1.splunk import get_splunk_client
from app.core.config import Settings
from app.integrations.splunk.client import SplunkClient
from app.integrations.splunk.hec_client import SplunkHecClient
from tests.conftest import auth_headers
from tests.test_validation_engine import _mock_search_sequence


def _sim_settings(hec_token: str = "hec-secret-token") -> Settings:
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        app_env="testing",
        jwt_secret_key="pytest-secret-key-with-sufficient-entropy-0987654321",
        splunk_base_url="https://splunk.lab.local:8089",
        splunk_auth_method="token",
        splunk_token="splunk-api-token",
        splunk_hec_url="https://splunk.lab.local:8088",
        splunk_hec_token=hec_token,
        splunk_hec_verify_tls=True,
        splunk_simulation_index="sentinelx_sim",
    )


def test_simulation_safety_gates_and_synthetic_preview(
    client: TestClient, seeded_users: Dict[str, str]
) -> None:
    eng_headers = auth_headers(client, "eng_user", seeded_users["engineer"])
    analyst_headers = auth_headers(client, "analyst_user", seeded_users["analyst"])
    viewer_headers = auth_headers(client, "viewer_user", seeded_users["viewer"])

    assert client.post("/api/v1/detections/sync-repo", headers=eng_headers).status_code == 200
    assert client.post("/api/v1/validations/seed-defaults", headers=eng_headers).status_code == 200

    assert (
        client.post("/api/v1/simulations/seed-defaults", headers=viewer_headers).status_code == 403
    )
    seeded = client.post("/api/v1/simulations/seed-defaults", headers=eng_headers)
    assert seeded.status_code == 200
    assert seeded.json()["created"] == 6

    # Viewer cannot execute simulation
    assert (
        client.post(
            "/api/v1/simulations/scenarios/SIM-WIN-4625/run",
            json={"confirm_execution": True},
            headers=viewer_headers,
        ).status_code
        == 403
    )

    # Requires explicit confirm_execution=true
    no_confirm = client.post(
        "/api/v1/simulations/scenarios/SIM-WIN-4625/run",
        json={"confirm_execution": False},
        headers=analyst_headers,
    )
    assert no_confirm.status_code == 400

    # Rejects privileged account targets
    priv_acct = client.post(
        "/api/v1/simulations/scenarios/SIM-WIN-4625/run",
        json={"confirm_execution": True, "test_account": "Administrator"},
        headers=analyst_headers,
    )
    assert priv_acct.status_code == 400

    # Requires confirm_external_target=true for splunk_hec mode
    no_ext_confirm = client.post(
        "/api/v1/simulations/scenarios/SIM-WIN-4625/run",
        json={
            "execution_mode": "splunk_hec",
            "confirm_execution": True,
            "confirm_external_target": False,
        },
        headers=analyst_headers,
    )
    assert no_ext_confirm.status_code == 400

    # Synthetic preview succeeds and tags every event with sentinelx_simulated=True
    preview = client.post(
        "/api/v1/simulations/scenarios/SIM-WIN-4625/run",
        json={
            "execution_mode": "synthetic_preview",
            "confirm_execution": True,
            "test_account": "SentinelX_Test",
        },
        headers=analyst_headers,
    )
    assert preview.status_code == 200
    body = preview.json()
    assert body["is_simulated"] is True
    assert body["status"] == "COMPLETED"
    assert body["event_count"] == 3
    assert all(ev["sentinelx_simulated"] is True for ev in body["generated_events"])
    assert all(ev["simulation_run_id"] == body["run_id"] for ev in body["generated_events"])


def test_simulation_hec_replay_links_validation_run(
    client: TestClient, seeded_users: Dict[str, str]
) -> None:
    eng_headers = auth_headers(client, "eng_user", seeded_users["engineer"])
    analyst_headers = auth_headers(client, "analyst_user", seeded_users["analyst"])

    assert client.post("/api/v1/detections/sync-repo", headers=eng_headers).status_code == 200
    assert client.post("/api/v1/validations/seed-defaults", headers=eng_headers).status_code == 200
    assert client.post("/api/v1/simulations/seed-defaults", headers=eng_headers).status_code == 200

    captured_hec_payloads: List[Dict[str, Any]] = []

    def hec_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/services/collector/event"
        assert request.headers.get("Authorization") == "Splunk hec-secret-token"
        captured_hec_payloads.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"text": "Success", "code": 0})

    settings = _sim_settings()
    mock_hec = SplunkHecClient(settings=settings, transport=httpx.MockTransport(hec_handler))
    mock_splunk = SplunkClient(
        settings=settings,
        transport=httpx.MockTransport(
            _mock_search_sequence(
                [
                    {"results": [{"count": "3"}]},
                    {
                        "results": [
                            {
                                "host": "SENTINELX-LAB-WIN11",
                                "target_user": "sentinelx_test",
                                "source_ip": "127.0.0.1",
                                "failed_attempts": "3",
                                "severity": "high",
                            }
                        ]
                    },
                ]
            )
        ),
        poll_interval_seconds=0.0,
    )
    client.app.dependency_overrides[get_hec_client] = lambda: mock_hec  # type: ignore[attr-defined]
    client.app.dependency_overrides[get_splunk_client] = lambda: mock_splunk  # type: ignore[attr-defined]

    resp = client.post(
        "/api/v1/simulations/scenarios/SIM-WIN-4625/run",
        json={
            "execution_mode": "splunk_hec",
            "confirm_execution": True,
            "confirm_external_target": True,
            "run_linked_validation": True,
        },
        headers=analyst_headers,
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "COMPLETED"
    assert body["linked_validation_run_id"] is not None
    assert len(captured_hec_payloads) == 3
    assert all(p["index"] == "sentinelx_sim" for p in captured_hec_payloads)
    assert all(p["event"]["sentinelx_simulated"] is True for p in captured_hec_payloads)
    assert "hec-secret-token" not in resp.text
