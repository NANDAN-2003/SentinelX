"""Mocked Splunk Enterprise REST API integration, error handling, and RBAC tests."""

from __future__ import annotations

import json
import ssl
from typing import Callable, Dict

import httpx
import pytest
from fastapi.testclient import TestClient

from app.api.v1.splunk import get_splunk_client
from app.core.config import Settings
from app.integrations.splunk.client import SplunkClient, sanitize_base_url
from app.integrations.splunk.exceptions import SplunkConfigError
from tests.conftest import auth_headers


def _splunk_settings(
    token: str = "super-secret-splunk-token",
    base_url: str = "https://splunk.lab.local:8089",
) -> Settings:
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        app_env="testing",
        jwt_secret_key="pytest-secret-key-with-sufficient-entropy-0987654321",
        splunk_base_url=base_url,
        splunk_auth_method="token",
        splunk_token=token,
        splunk_verify_tls=True,
        splunk_default_index="main",
        splunk_request_timeout_seconds=10,
    )


def _override_splunk(
    client: TestClient,
    handler: Callable[[httpx.Request], httpx.Response],
    settings: Settings,
) -> None:
    transport = httpx.MockTransport(handler)
    mock_splunk = SplunkClient(settings=settings, transport=transport, poll_interval_seconds=0.0)
    client.app.dependency_overrides[get_splunk_client] = lambda: mock_splunk  # type: ignore[attr-defined]


def test_tls_verified_by_default_and_url_sanitized() -> None:
    default_cfg = Settings(
        _env_file=None,  # type: ignore[call-arg]
        app_env="testing",
        jwt_secret_key="pytest-secret-key-with-sufficient-entropy-0987654321",
    )
    assert default_cfg.splunk_verify_tls is True
    assert sanitize_base_url("https://user:pass@splunk.local:8089/") == "https://splunk.local:8089"

    with pytest.raises(SplunkConfigError):
        sanitize_base_url("ftp://splunk.local:8089")


def test_splunk_unauthenticated_and_viewer_rbac(
    client: TestClient, seeded_users: Dict[str, str]
) -> None:
    assert client.get("/api/v1/splunk/health").status_code == 401
    assert client.get("/api/v1/splunk/alerts").status_code == 401

    viewer_headers = auth_headers(client, "viewer_user", seeded_users["viewer"])
    # Viewer can inspect health status, but cannot trigger searches or query alerts/events
    assert client.get("/api/v1/splunk/alerts", headers=viewer_headers).status_code == 403
    assert client.get("/api/v1/splunk/events", headers=viewer_headers).status_code == 403
    assert (
        client.post(
            "/api/v1/splunk/detections/SENTINELX-WIN-001/run",
            json={},
            headers=viewer_headers,
        ).status_code
        == 403
    )


def test_splunk_health_connected_and_secret_not_exposed(
    client: TestClient, seeded_users: Dict[str, str]
) -> None:
    settings = _splunk_settings(token="do-not-leak-this-token")

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("Authorization") == "Bearer do-not-leak-this-token"
        if request.url.path == "/services/server/info":
            return httpx.Response(
                200,
                json={
                    "entry": [
                        {
                            "name": "splunk-srv",
                            "content": {"version": "9.3.1", "serverName": "splunk-srv"},
                        }
                    ]
                },
            )
        if request.url.path == "/services/data/indexes/main":
            return httpx.Response(200, json={"entry": [{"name": "main"}]})
        return httpx.Response(404)

    _override_splunk(client, handler, settings)
    headers = auth_headers(client, "analyst_user", seeded_users["analyst"])
    resp = client.get("/api/v1/splunk/health", headers=headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "connected"
    assert body["splunk_version"] == "9.3.1"
    assert body["index_accessible"] is True
    assert body["verify_tls"] is True
    assert "do-not-leak-this-token" not in json.dumps(body)


@pytest.mark.parametrize(
    ("exc_or_status", "expected_status"),
    [
        (401, "auth_failed"),
        ("connect_error", "unreachable"),
        ("tls_error", "tls_error"),
        ("timeout", "timeout"),
    ],
)
def test_splunk_health_error_classifications(
    client: TestClient,
    seeded_users: Dict[str, str],
    exc_or_status: object,
    expected_status: str,
) -> None:
    settings = _splunk_settings()

    def handler(request: httpx.Request) -> httpx.Response:
        if exc_or_status == 401:
            return httpx.Response(401, json={"messages": [{"text": "Unauthorized"}]})
        if exc_or_status == "connect_error":
            raise httpx.ConnectError("Connection refused", request=request)
        if exc_or_status == "tls_error":
            err = httpx.ConnectError("SSL verify failed", request=request)
            err.__cause__ = ssl.SSLError("CERTIFICATE_VERIFY_FAILED")
            raise err
        if exc_or_status == "timeout":
            raise httpx.ReadTimeout("Read timed out", request=request)
        return httpx.Response(500)

    _override_splunk(client, handler, settings)
    headers = auth_headers(client, "analyst_user", seeded_users["analyst"])
    resp = client.get("/api/v1/splunk/health", headers=headers)
    assert resp.status_code == 200
    assert resp.json()["status"] == expected_status
    assert "super-secret-splunk-token" not in resp.text


def test_splunk_health_misconfigured_without_token(
    client: TestClient, seeded_users: Dict[str, str]
) -> None:
    settings = _splunk_settings(token="")
    _override_splunk(client, lambda _req: httpx.Response(200), settings)
    headers = auth_headers(client, "analyst_user", seeded_users["analyst"])
    resp = client.get("/api/v1/splunk/health", headers=headers)
    assert resp.status_code == 200
    assert resp.json()["status"] == "misconfigured"


def test_run_approved_detection_and_disabled_gate(
    client: TestClient, seeded_users: Dict[str, str]
) -> None:
    eng_headers = auth_headers(client, "eng_user", seeded_users["engineer"])
    analyst_headers = auth_headers(client, "analyst_user", seeded_users["analyst"])

    # Sync canonical SENTINELX-WIN-001
    assert client.post("/api/v1/detections/sync-repo", headers=eng_headers).status_code == 200

    poll_count = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/services/search/jobs" and request.method == "POST":
            return httpx.Response(201, json={"sid": "sid-12345"})
        if request.url.path == "/services/search/jobs/sid-12345":
            poll_count["n"] += 1
            done = poll_count["n"] >= 2
            return httpx.Response(
                200,
                json={
                    "entry": [
                        {
                            "content": {
                                "isDone": done,
                                "isFailed": False,
                                "scanCount": 12,
                                "eventCount": 3,
                                "resultCount": 1,
                                "runDuration": 0.42,
                            }
                        }
                    ]
                },
            )
        if request.url.path == "/services/search/jobs/sid-12345/results":
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "_time": "2026-12-10T10:00:00",
                            "host": "DESKTOP-01LOC5F",
                            "target_user": "sentinelx_test",
                            "failed_attempts": "3",
                        }
                    ]
                },
            )
        return httpx.Response(404)

    _override_splunk(client, handler, _splunk_settings())

    run_resp = client.post(
        "/api/v1/splunk/detections/SENTINELX-WIN-001/run",
        json={"earliest_time": "-15m", "latest_time": "now", "max_results": 50},
        headers=analyst_headers,
    )
    assert run_resp.status_code == 200
    run_body = run_resp.json()
    assert run_body["sid"] == "sid-12345"
    assert run_body["result_count"] == 1
    assert run_body["results"][0]["target_user"] == "sentinelx_test"

    # Disable detection: analyst cannot run disabled rule even with allow_disabled=True
    assert (
        client.post(
            "/api/v1/detections/SENTINELX-WIN-001/disable", headers=eng_headers
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/api/v1/splunk/detections/SENTINELX-WIN-001/run",
            json={"allow_disabled": False},
            headers=analyst_headers,
        ).status_code
        == 409
    )
    assert (
        client.post(
            "/api/v1/splunk/detections/SENTINELX-WIN-001/run",
            json={"allow_disabled": True},
            headers=analyst_headers,
        ).status_code
        == 403
    )


def test_run_detection_handles_malformed_search_and_alerts(
    client: TestClient, seeded_users: Dict[str, str]
) -> None:
    eng_headers = auth_headers(client, "eng_user", seeded_users["engineer"])
    analyst_headers = auth_headers(client, "analyst_user", seeded_users["analyst"])
    assert client.post("/api/v1/detections/sync-repo", headers=eng_headers).status_code == 200

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/services/search/jobs":
            return httpx.Response(
                400, json={"messages": [{"type": "FATAL", "text": "Unknown search command"}]}
            )
        if request.url.path == "/services/alerts/fired_alerts":
            return httpx.Response(
                200,
                json={
                    "entry": [
                        {
                            "name": "SentinelX - Windows Brute Force Detection",
                            "updated": "2026-12-10T10:05:00Z",
                            "content": {
                                "severity": 4,
                                "triggered_alerts": 1,
                                "savedsearch_name": "SentinelX - Windows Brute Force Detection",
                                "sid": "scheduler__admin__search__RMD5",
                            },
                        }
                    ]
                },
            )
        return httpx.Response(404)

    _override_splunk(client, handler, _splunk_settings())

    bad_run = client.post(
        "/api/v1/splunk/detections/SENTINELX-WIN-001/run",
        json={},
        headers=analyst_headers,
    )
    assert bad_run.status_code == 400
    assert "Unknown search command" in bad_run.json()["detail"]

    alerts = client.get("/api/v1/splunk/alerts", headers=analyst_headers)
    assert alerts.status_code == 200
    assert alerts.json()["count"] == 1
    assert (
        alerts.json()["alerts"][0]["savedsearch_name"]
        == "SentinelX - Windows Brute Force Detection"
    )

    # Events endpoint rejects unsafe index filter
    bad_events = client.get(
        "/api/v1/splunk/events",
        params={"index": "main | delete"},
        headers=analyst_headers,
    )
    assert bad_events.status_code == 400


def test_splunk_health_handles_non_json_html_and_invalid_ca_bundle(
    client: TestClient, seeded_users: Dict[str, str], tmp_path: object
) -> None:
    from pathlib import Path

    headers = auth_headers(client, "analyst_user", seeded_users["analyst"])

    # 1. HTML response (e.g., accidentally pointing SPLUNK_BASE_URL at Splunk Web :8000)
    _override_splunk(
        client,
        lambda _req: httpx.Response(200, text="<html><body>Splunk Login</body></html>"),
        _splunk_settings(),
    )
    html_resp = client.get("/api/v1/splunk/health", headers=headers)
    assert html_resp.status_code == 200
    assert html_resp.json()["status"] == "error"
    assert ":8089" in html_resp.json()["message"]

    # 2. Invalid/corrupt CA bundle file raises SplunkTLSError instead of unhandled 500
    from app.integrations.splunk.exceptions import SplunkTLSError

    bad_ca = Path(str(tmp_path)) / "bad_ca.pem"
    bad_ca.write_text("not a valid certificate", encoding="utf-8")
    bad_cfg = Settings(
        _env_file=None,  # type: ignore[call-arg]
        app_env="testing",
        jwt_secret_key="pytest-secret-key-with-sufficient-entropy-0987654321",
        splunk_base_url="https://splunk.lab.local:8089",
        splunk_token="tok",
        splunk_verify_tls=True,
        splunk_ca_bundle=str(bad_ca),
    )
    with pytest.raises(SplunkTLSError):
        SplunkClient(bad_cfg)._build_client()

    # 3. Missing CA bundle returns clean misconfigured status on /health
    missing_cfg = Settings(
        _env_file=None,  # type: ignore[call-arg]
        app_env="testing",
        jwt_secret_key="pytest-secret-key-with-sufficient-entropy-0987654321",
        splunk_base_url="https://splunk.lab.local:8089",
        splunk_token="tok",
        splunk_verify_tls=True,
        splunk_ca_bundle=str(Path(str(tmp_path)) / "missing.pem"),
    )
    _override_splunk(client, lambda _req: httpx.Response(200), missing_cfg)
    ca_resp = client.get("/api/v1/splunk/health", headers=headers)
    assert ca_resp.status_code == 200
    assert ca_resp.json()["status"] == "misconfigured"


def test_list_splunk_indexes_filters_internal_indexes(
    client: TestClient, seeded_users: Dict[str, str]
) -> None:
    analyst_headers = auth_headers(client, "analyst_user", seeded_users["analyst"])

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/services/data/indexes":
            return httpx.Response(
                200,
                json={
                    "entry": [
                        {"name": "_internal", "content": {"totalEventCount": 5000}},
                        {"name": "main", "content": {"totalEventCount": 12}},
                        {"name": "wineventlog", "content": {"totalEventCount": 340}},
                    ]
                },
            )
        return httpx.Response(404)

    _override_splunk(client, handler, _splunk_settings())
    resp = client.get("/api/v1/splunk/indexes", headers=analyst_headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body["count"] == 2
    assert [idx["name"] for idx in body["indexes"]] == ["wineventlog", "main"]


def test_events_keyword_search_quotes_query_safely(
    client: TestClient, seeded_users: Dict[str, str]
) -> None:
    analyst_headers = auth_headers(client, "analyst_user", seeded_users["analyst"])
    captured_search = {"spl": ""}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/services/search/jobs" and request.method == "POST":
            captured_search["spl"] = request.content.decode("utf-8")
            return httpx.Response(201, json={"sid": "sid-kw-1"})
        if request.url.path == "/services/search/jobs/sid-kw-1":
            return httpx.Response(
                200, json={"entry": [{"content": {"isDone": True, "resultCount": 1}}]}
            )
        if request.url.path == "/services/search/jobs/sid-kw-1/results":
            return httpx.Response(
                200, json={"results": [{"host": "DESKTOP-01LOC5F", "EventCode": "4625"}]}
            )
        return httpx.Response(404)

    _override_splunk(client, handler, _splunk_settings())
    resp = client.get(
        "/api/v1/splunk/events",
        params={"index": "*", "q": "SentinelX_Test"},
        headers=analyst_headers,
    )
    assert resp.status_code == 200
    assert resp.json()["result_count"] == 1
    assert "SentinelX_Test" in captured_search["spl"]


def test_splunk_preflight_checks_for_win001(
    client: TestClient, seeded_users: Dict[str, str]
) -> None:
    eng_headers = auth_headers(client, "eng_user", seeded_users["engineer"])
    analyst_headers = auth_headers(client, "analyst_user", seeded_users["analyst"])
    assert client.post("/api/v1/detections/sync-repo", headers=eng_headers).status_code == 200

    # 1. Missing 'user' field extraction + wider window (-24h vs inline -5m) -> not_ready
    def missing_user_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/services/server/info":
            return httpx.Response(
                200, json={"entry": [{"content": {"version": "9.3.1", "serverName": "lab"}}]}
            )
        if request.url.path == "/services/data/indexes/main":
            return httpx.Response(200, json={"entry": [{"name": "main"}]})
        if request.url.path == "/services/search/jobs" and request.method == "POST":
            return httpx.Response(201, json={"sid": "sid-pf-1"})
        if request.url.path == "/services/search/jobs/sid-pf-1":
            return httpx.Response(
                200, json={"entry": [{"content": {"isDone": True, "resultCount": 1}}]}
            )
        if request.url.path == "/services/search/jobs/sid-pf-1/results":
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "event_count": "4",
                            "user_count": "0",
                            "account_name_count": "4",
                            "src_ip_count": "0",
                            "source_network_address_count": "4",
                            "host_count": "1",
                        }
                    ]
                },
            )
        return httpx.Response(404)

    _override_splunk(client, missing_user_handler, _splunk_settings())
    pf_bad = client.get(
        "/api/v1/splunk/detections/SENTINELX-WIN-001/preflight",
        params={"earliest_time": "-24h"},
        headers=analyst_headers,
    )
    assert pf_bad.status_code == 200
    bad_body = pf_bad.json()
    assert bad_body["status"] == "not_ready"
    assert bad_body["telemetry_present"] is True
    assert bad_body["event_count"] == 4
    assert bad_body["inline_earliest"] == "-5m"
    checks_by_name = {c["name"]: c for c in bad_body["checks"]}
    assert checks_by_name["field_extraction_user"]["status"] == "fail"
    assert checks_by_name["field_extraction_src_ip"]["status"] == "warn"
    assert checks_by_name["time_window"]["status"] == "warn"

    # 2. Healthy telemetry and extracted fields within -5m -> warnings only (index=*)
    def ready_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/services/server/info":
            return httpx.Response(
                200, json={"entry": [{"content": {"version": "9.3.1", "serverName": "lab"}}]}
            )
        if request.url.path == "/services/data/indexes/main":
            return httpx.Response(200, json={"entry": [{"name": "main"}]})
        if request.url.path == "/services/search/jobs" and request.method == "POST":
            return httpx.Response(201, json={"sid": "sid-pf-2"})
        if request.url.path == "/services/search/jobs/sid-pf-2":
            return httpx.Response(
                200, json={"entry": [{"content": {"isDone": True, "resultCount": 1}}]}
            )
        if request.url.path == "/services/search/jobs/sid-pf-2/results":
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "event_count": "5",
                            "user_count": "5",
                            "account_name_count": "5",
                            "src_ip_count": "5",
                            "source_network_address_count": "5",
                            "host_count": "1",
                        }
                    ]
                },
            )
        return httpx.Response(404)

    _override_splunk(client, ready_handler, _splunk_settings())
    pf_ok = client.get(
        "/api/v1/splunk/detections/SENTINELX-WIN-001/preflight",
        params={"earliest_time": "-5m"},
        headers=analyst_headers,
    )
    assert pf_ok.status_code == 200
    ok_body = pf_ok.json()
    assert ok_body["status"] == "warnings"  # index=* warning
    ok_checks = {c["name"]: c for c in ok_body["checks"]}
    assert ok_checks["telemetry_presence"]["status"] == "pass"
    assert ok_checks["field_extraction_user"]["status"] == "pass"
    assert ok_checks["field_extraction_src_ip"]["status"] == "pass"
    assert ok_checks["time_window"]["status"] == "pass"


def test_tls_ca_bundle_and_check_hostname_toggle(monkeypatch: pytest.MonkeyPatch) -> None:
    from pathlib import Path as _Path

    monkeypatch.delenv("SSLKEYLOGFILE", raising=False)
    repo_root = _Path(__file__).resolve().parents[2]
    ca_pem = repo_root / "secrets" / "splunk-ca.pem"
    if not ca_pem.is_file():
        pytest.skip("secrets/splunk-ca.pem not present")

    strict_cfg = Settings(
        _env_file=None,  # type: ignore[call-arg]
        app_env="testing",
        jwt_secret_key="pytest-secret-key-with-sufficient-entropy-0987654321",
        splunk_base_url="https://localhost:8089",
        splunk_token="tok",
        splunk_verify_tls=True,
        splunk_tls_check_hostname=True,
        splunk_ca_bundle="../secrets/splunk-ca.pem",
    )
    strict_ctx = SplunkClient(settings=strict_cfg)._resolve_verify_option()
    assert isinstance(strict_ctx, ssl.SSLContext)
    assert strict_ctx.verify_mode == ssl.CERT_REQUIRED
    assert strict_ctx.check_hostname is True

    lab_cfg = strict_cfg.model_copy(update={"splunk_tls_check_hostname": False})
    lab_ctx = SplunkClient(settings=lab_cfg)._resolve_verify_option()
    assert isinstance(lab_ctx, ssl.SSLContext)
    assert lab_ctx.verify_mode == ssl.CERT_REQUIRED
    assert lab_ctx.check_hostname is False
