import json
import sqlite3

import httpx
import pytest
from fastapi.testclient import TestClient

import main

client = TestClient(main.app)


class FakeResponse:
    def __init__(self, status_code: int, payload: dict):
        self.status_code = status_code
        self._payload = payload

    def json(self):
        return self._payload


class FakeHttpxClient:
    def __init__(self, responses, recorded_calls=None):
        self._responses = list(responses)
        self._recorded_calls = recorded_calls if recorded_calls is not None else []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def post(self, url, headers=None, data=None):
        self._recorded_calls.append(("POST", url, headers, data))
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def get(self, url, headers=None):
        self._recorded_calls.append(("GET", url, headers, None))
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def clean_sandbox_ok(
    url="https://example.com/",
    redirects=None,
    password_fields=0,
    download_attempts=None,
    blocked_requests=None,
):
    return {
        "ok": True,
        "final_url": url,
        "redirects": redirects or [],
        "page_title": "Example Domain",
        "password_fields": password_fields,
        "download_attempts": download_attempts or [],
        "blocked_requests": blocked_requests or [],
        "screenshot_base64": "",
    }


def vt_completed_responses(status="completed", stats=None):
    stats = (
        stats
        if stats is not None
        else {"malicious": 0, "suspicious": 0, "harmless": 60, "undetected": 5}
    )
    poll_count = 1 if status == "completed" else 3
    return [
        FakeResponse(404, {"error": {"code": "NotFoundError"}}),
        FakeResponse(200, {"data": {"type": "analysis", "id": "u-test-123"}}),
        *[
            FakeResponse(200, {"data": {"attributes": {"status": status, "stats": stats}}})
            for _ in range(poll_count)
        ],
    ]


@pytest.fixture(autouse=True)
def temp_db_and_demo_mode(tmp_path, monkeypatch):
    test_db_path = tmp_path / "test_scans.db"
    monkeypatch.setattr(main, "DB_PATH", test_db_path)
    monkeypatch.setattr(main.time, "sleep", lambda _: None)
    monkeypatch.setenv("DEMO_MODE", "true")
    monkeypatch.delenv("VT_API_KEY", raising=False)
    main.init_db()
    yield test_db_path


def test_history_starts_empty():
    response = client.get("/api/history")
    assert response.status_code == 200
    assert response.json() == []


@pytest.mark.parametrize(
    "url,expected_verdict",
    [
        ("https://example.com", "safe"),
        ("https://example.com/", "safe"),
        ("http://login-verify-account.example.com/update", "suspicious"),
        ("http://198.51.100.42/free-prize-claim", "dangerous"),
        ("https://timeout.example.invalid", "unable_to_verify"),
        ("https://some-other-site.example.org", "unable_to_verify"),
    ],
)
def test_scan_mock_verdicts_in_demo_mode(url, expected_verdict):
    response = client.post("/api/scan", json={"url": url})
    assert response.status_code == 200
    data = response.json()

    assert isinstance(data["id"], int)
    assert data["verdict"] == expected_verdict
    assert isinstance(data["reasons"], list) and len(data["reasons"]) > 0
    assert data["simulated"] is True
    assert isinstance(data["scanned_at"], str) and len(data["scanned_at"]) > 0


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "example.com",
        "ftp://example.com/file",
        "javascript:alert(1)",
        "https://",
        "https://localhost",
        "https://example.com/has space",
        "https://example.com/" + ("a" * 2048),
    ],
)
def test_scan_rejects_invalid_urls(bad_url):
    response = client.post("/api/scan", json={"url": bad_url})
    assert response.status_code == 400
    assert "detail" in response.json()
    assert client.get("/api/history").json() == []


def test_strips_credentials_and_query_string_before_saving(temp_db_and_demo_mode):
    raw_url = "https://alice:secret123@example.com/login?token=abc&next=/home#section"
    response = client.post("/api/scan", json={"url": raw_url})
    assert response.status_code == 200

    data = response.json()
    assert data["url"] == "https://example.com/login"

    with sqlite3.connect(temp_db_and_demo_mode) as conn:
        row = conn.execute(
            "SELECT url, verdict, reasons, simulated, scanned_at FROM scans WHERE id = ?",
            (data["id"],),
        ).fetchone()

    assert row is not None
    assert row[0] == "https://example.com/login"
    assert isinstance(json.loads(row[2]), list)
    assert row[3] == 1


def test_history_returns_latest_20_newest_first():
    for i in range(25):
        client.post("/api/scan", json={"url": f"https://site-{i}.example.org"})

    response = client.get("/api/history")
    assert response.status_code == 200
    items = response.json()

    assert len(items) == 20
    assert items[0]["url"] == "https://site-24.example.org"
    assert items[-1]["url"] == "https://site-5.example.org"


def test_vt_missing_api_key_returns_unable_to_verify(monkeypatch):
    monkeypatch.setenv("DEMO_MODE", "false")
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.setattr(main.sandbox, "run_sandbox_inspection", lambda url: clean_sandbox_ok(url))

    response = client.post("/api/scan", json={"url": "https://example.com"})
    assert response.status_code == 200
    data = response.json()
    assert data["simulated"] is False
    assert data["verdict"] == "unable_to_verify"
    assert any("VT_API_KEY" in r for r in data["reasons"])


@pytest.mark.parametrize(
    "status,stats,expected_verdict",
    [
        ("completed", {"malicious": 5, "suspicious": 1, "harmless": 50, "undetected": 5}, "dangerous"),
        ("completed", {"malicious": 1, "suspicious": 0, "harmless": 55, "undetected": 5}, "suspicious"),
        ("completed", {"malicious": 0, "suspicious": 2, "harmless": 55, "undetected": 5}, "suspicious"),
        ("completed", {"malicious": 0, "suspicious": 0, "harmless": 60, "undetected": 5}, "safe"),
        ("queued", {}, "unable_to_verify"),
        ("in-progress", {"malicious": 0, "suspicious": 0, "harmless": 2}, "unable_to_verify"),
    ],
)
def test_vt_verdict_mapping_and_sanitized_submission(monkeypatch, status, stats, expected_verdict):
    monkeypatch.setenv("DEMO_MODE", "false")
    monkeypatch.setenv("VT_API_KEY", "fake-test-key")

    recorded = []
    responses = vt_completed_responses(status=status, stats=stats)
    monkeypatch.setattr(main.httpx, "Client", lambda timeout: FakeHttpxClient(responses, recorded))
    monkeypatch.setattr(main.sandbox, "run_sandbox_inspection", lambda url: clean_sandbox_ok(url))

    response = client.post(
        "/api/scan",
        json={"url": "https://alice:secret@example.com/path?token=xyz#top"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["simulated"] is False
    assert data["verdict"] == expected_verdict
    assert data["url"] == "https://example.com/path"

    assert recorded[0][0] == "GET"
    assert recorded[0][1].startswith("https://www.virustotal.com/api/v3/urls/")
    assert recorded[1][0] == "POST"
    assert recorded[1][1] == "https://www.virustotal.com/api/v3/urls"
    assert recorded[1][3] == {"url": "https://example.com/path"}
    assert recorded[1][2]["x-apikey"] == "fake-test-key"


def test_vt_uses_existing_report_first_without_resubmitting(monkeypatch):
    monkeypatch.setenv("DEMO_MODE", "false")
    monkeypatch.setenv("VT_API_KEY", "fake-test-key")

    recorded = []
    responses = [
        FakeResponse(
            200,
            {
                "data": {
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": 0,
                            "suspicious": 0,
                            "harmless": 62,
                            "undetected": 3,
                        }
                    }
                }
            },
        )
    ]
    monkeypatch.setattr(main.httpx, "Client", lambda timeout: FakeHttpxClient(responses, recorded))
    monkeypatch.setattr(main.sandbox, "run_sandbox_inspection", lambda url: clean_sandbox_ok(url))

    response = client.post("/api/scan", json={"url": "https://example.com"})
    assert response.status_code == 200
    data = response.json()
    assert data["verdict"] == "safe"
    assert len(recorded) == 1
    assert recorded[0][0] == "GET"
    assert recorded[0][1].startswith("https://www.virustotal.com/api/v3/urls/")


def test_vt_rate_limit_returns_unable_to_verify(monkeypatch):
    monkeypatch.setenv("DEMO_MODE", "false")
    monkeypatch.setenv("VT_API_KEY", "fake-test-key")

    responses = [FakeResponse(429, {"error": {"code": "QuotaExceededError"}})]
    monkeypatch.setattr(main.httpx, "Client", lambda timeout: FakeHttpxClient(responses))
    monkeypatch.setattr(main.sandbox, "run_sandbox_inspection", lambda url: clean_sandbox_ok(url))

    response = client.post("/api/scan", json={"url": "https://example.com"})
    assert response.status_code == 200
    data = response.json()
    assert data["verdict"] == "unable_to_verify"
    assert any("rate limit" in r.lower() for r in data["reasons"])


def test_vt_api_500_failure_never_returns_safe(monkeypatch):
    monkeypatch.setenv("DEMO_MODE", "false")
    monkeypatch.setenv("VT_API_KEY", "fake-test-key")

    responses = [
        FakeResponse(404, {"error": {"code": "NotFoundError"}}),
        FakeResponse(500, {"error": {"message": "server error"}}),
    ]
    monkeypatch.setattr(main.httpx, "Client", lambda timeout: FakeHttpxClient(responses))
    monkeypatch.setattr(main.sandbox, "run_sandbox_inspection", lambda url: clean_sandbox_ok(url))

    response = client.post("/api/scan", json={"url": "https://example.com"})
    assert response.status_code == 200
    data = response.json()
    assert data["verdict"] == "unable_to_verify"


def test_vt_timeout_returns_unable_to_verify(monkeypatch):
    monkeypatch.setenv("DEMO_MODE", "false")
    monkeypatch.setenv("VT_API_KEY", "fake-test-key")

    responses = [httpx.ReadTimeout("timed out")]
    monkeypatch.setattr(main.httpx, "Client", lambda timeout: FakeHttpxClient(responses))
    monkeypatch.setattr(main.sandbox, "run_sandbox_inspection", lambda url: clean_sandbox_ok(url))

    response = client.post("/api/scan", json={"url": "https://example.com"})
    assert response.status_code == 200
    data = response.json()
    assert data["verdict"] == "unable_to_verify"
    assert any("timed out" in r.lower() for r in data["reasons"])


def test_missing_sandbox_data_never_produces_safe(monkeypatch):
    monkeypatch.setenv("DEMO_MODE", "false")
    monkeypatch.setenv("VT_API_KEY", "fake-test-key")

    monkeypatch.setattr(main.httpx, "Client", lambda timeout: FakeHttpxClient(vt_completed_responses()))
    monkeypatch.setattr(
        main.sandbox,
        "run_sandbox_inspection",
        lambda url: {"ok": False, "verdict": "unable_to_verify", "reason": "Docker isolation is unavailable."},
    )

    response = client.post("/api/scan", json={"url": "https://example.com"})
    assert response.status_code == 200
    data = response.json()
    assert data["verdict"] == "unable_to_verify"
    assert any("Docker isolation is unavailable" in r for r in data["reasons"])


def test_dangerous_vt_overrides_missing_sandbox(monkeypatch):
    monkeypatch.setenv("DEMO_MODE", "false")
    monkeypatch.setenv("VT_API_KEY", "fake-test-key")

    responses = vt_completed_responses(stats={"malicious": 6, "suspicious": 0, "harmless": 40, "undetected": 5})
    monkeypatch.setattr(main.httpx, "Client", lambda timeout: FakeHttpxClient(responses))
    monkeypatch.setattr(
        main.sandbox,
        "run_sandbox_inspection",
        lambda url: {"ok": False, "verdict": "unable_to_verify", "reason": "Docker isolation is unavailable."},
    )

    response = client.post("/api/scan", json={"url": "https://example.com"})
    assert response.status_code == 200
    data = response.json()
    assert data["verdict"] == "dangerous"


def test_cross_domain_redirect_is_flagged_suspicious(monkeypatch):
    monkeypatch.setenv("DEMO_MODE", "false")
    monkeypatch.setenv("VT_API_KEY", "fake-test-key")

    monkeypatch.setattr(main.httpx, "Client", lambda timeout: FakeHttpxClient(vt_completed_responses()))
    monkeypatch.setattr(
        main.sandbox,
        "run_sandbox_inspection",
        lambda url: clean_sandbox_ok(
            url="https://other-login.example.net/signin",
            redirects=["https://example.com/go", "https://other-login.example.net/signin"],
        ),
    )

    response = client.post("/api/scan", json={"url": "https://example.com"})
    assert response.status_code == 200
    data = response.json()
    assert data["verdict"] == "suspicious"
    assert any("different domain" in r.lower() for r in data["reasons"])


def test_private_address_in_sandbox_never_produces_safe(monkeypatch):
    monkeypatch.setenv("DEMO_MODE", "false")
    monkeypatch.setenv("VT_API_KEY", "fake-test-key")

    monkeypatch.setattr(main.httpx, "Client", lambda timeout: FakeHttpxClient(vt_completed_responses()))
    # Offline mock: sandbox validator blocks 127.0.0.1 even if VT returned clean
    monkeypatch.setattr(
        main.sandbox,
        "run_sandbox_inspection",
        lambda url: main.sandbox.run_sandbox_inspection.__wrapped__(url)
        if hasattr(main.sandbox.run_sandbox_inspection, "__wrapped__")
        else {"ok": False, "verdict": "unable_to_verify", "reason": "Blocked IP address: 127.0.0.1"},
    )
    response = client.post("/api/scan", json={"url": "http://127.0.0.1/"})
    assert response.status_code == 200
    data = response.json()
    assert data["verdict"] != "safe"
    assert data["verdict"] == "unable_to_verify"
    assert any("127.0.0.1" in r for r in data["reasons"])


def test_download_attempt_and_http_password_field_are_suspicious(monkeypatch):
    monkeypatch.setenv("DEMO_MODE", "false")
    monkeypatch.setenv("VT_API_KEY", "fake-test-key")

    monkeypatch.setattr(main.httpx, "Client", lambda timeout: FakeHttpxClient(vt_completed_responses()))
    monkeypatch.setattr(
        main.sandbox,
        "run_sandbox_inspection",
        lambda url: clean_sandbox_ok(
            url="http://example.com/login",
            password_fields=1,
            download_attempts=[{"url": "http://example.com/drop.exe", "suggested_filename": "drop.exe"}],
        ),
    )

    response = client.post("/api/scan", json={"url": "http://example.com/login"})
    assert response.status_code == 200
    data = response.json()
    assert data["verdict"] == "suspicious"
    assert any("download" in r.lower() for r in data["reasons"])
    assert any("password field" in r.lower() for r in data["reasons"])


def test_blocked_internal_subresource_is_suspicious(monkeypatch):
    monkeypatch.setenv("DEMO_MODE", "false")
    monkeypatch.setenv("VT_API_KEY", "fake-test-key")

    monkeypatch.setattr(main.httpx, "Client", lambda timeout: FakeHttpxClient(vt_completed_responses()))
    monkeypatch.setattr(
        main.sandbox,
        "run_sandbox_inspection",
        lambda url: clean_sandbox_ok(
            url="https://example.com/",
            blocked_requests=["http://169.254.169.254/latest/meta-data/"],
        ),
    )

    response = client.post("/api/scan", json={"url": "https://example.com"})
    assert response.status_code == 200
    data = response.json()
    assert data["verdict"] == "suspicious"
    assert any("metadata" in r.lower() or "private" in r.lower() for r in data["reasons"])


def test_serves_frontend_index():
    response = client.get("/")
    assert response.status_code == 200
    assert "Safe Link Analyzer" in response.text
