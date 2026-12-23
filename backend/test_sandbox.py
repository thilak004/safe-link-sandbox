import json
import subprocess

import pytest

import sandbox


def fake_resolver_factory(mapping):
    def _resolve(hostname: str):
        if hostname not in mapping:
            raise OSError("unknown host")
        return mapping[hostname]

    return _resolve


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost",
        "http://localhost:8000/admin",
        "http://sub.localhost/secret",
        "http://127.0.0.1",
        "http://127.12.34.56",
        "http://[::1]/",
        "http://0.0.0.0/",
        "http://10.0.0.1/",
        "http://172.16.0.5/",
        "http://192.168.1.1/",
        "http://100.64.0.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://[fd00:ec2::254]/",
        "http://[fe80::1]/",
        "http://[fc00::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:169.254.169.254]/",
        "file:///etc/passwd",
        "ftp://example.com/file",
        "javascript:alert(1)",
    ],
)
def test_blocks_local_private_link_local_and_metadata_urls(url):
    allowed, reason = sandbox.validate_url_target(url)
    assert allowed is False
    assert reason


@pytest.mark.parametrize(
    "resolved_ip",
    [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.5.4",
        "192.168.10.20",
        "169.254.169.254",
        "::1",
        "fe80::1",
        "fd00:ec2::254",
        "::ffff:127.0.0.1",
    ],
)
def test_blocks_hostnames_resolving_to_internal_ips_after_dns(resolved_ip):
    resolver = fake_resolver_factory({"evil.example.com": [resolved_ip]})
    allowed, reason = sandbox.validate_url_target("https://evil.example.com", resolver=resolver)
    assert allowed is False
    assert "Blocked" in reason


def test_blocks_if_any_resolved_ip_is_private():
    resolver = fake_resolver_factory({"mixed.example.com": ["93.184.216.34", "10.0.0.8"]})
    allowed, _ = sandbox.validate_url_target("https://mixed.example.com", resolver=resolver)
    assert allowed is False


def test_allows_public_ip_after_dns():
    resolver = fake_resolver_factory({"example.com": ["93.184.216.34"]})
    allowed, reason = sandbox.validate_url_target("https://example.com", resolver=resolver)
    assert allowed is True
    assert reason == "ok"


def test_refuses_to_open_url_when_docker_is_unavailable(monkeypatch):
    resolver = fake_resolver_factory({"example.com": ["93.184.216.34"]})
    monkeypatch.setattr(sandbox, "is_docker_available", lambda: False)

    called = False

    def fail_if_called(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("Should not invoke subprocess when Docker is unavailable")

    monkeypatch.setattr(subprocess, "run", fail_if_called)

    result = sandbox.run_sandbox_inspection("https://example.com", resolver=resolver)
    assert result["ok"] is False
    assert result["verdict"] == "unable_to_verify"
    assert "unavailable" in result["reason"].lower()
    assert called is False


def test_docker_command_has_isolation_hardening_and_no_mounts_or_secrets():
    cmd = sandbox.build_docker_command("https://example.com")
    joined = " ".join(cmd)

    assert "--rm" in cmd
    assert "--read-only" in cmd
    assert "--user" in cmd and "1001:1001" in cmd
    assert "--cap-drop" in cmd and "ALL" in cmd
    assert "--memory=512m" in cmd
    assert "--cpus=1.0" in cmd
    assert "--pids-limit=128" in cmd
    assert "no-new-privileges" in joined

    # Explicitly verify NO host mounts, NO Docker socket, NO env secrets
    assert "-v" not in cmd
    assert "--volume" not in cmd
    assert "--mount" not in cmd
    assert "docker.sock" not in joined
    assert "-e" not in cmd
    assert "--env" not in cmd
    assert "VT_API_KEY" not in joined


def test_run_sandbox_returns_worker_json_when_docker_available(monkeypatch):
    resolver = fake_resolver_factory({"example.com": ["93.184.216.34"]})
    monkeypatch.setattr(sandbox, "is_docker_available", lambda: True)

    fake_payload = {
        "ok": True,
        "final_url": "https://example.com/",
        "redirects": ["https://example.com/start"],
        "page_title": "Example Domain",
        "password_fields": 0,
        "download_attempts": [],
        "blocked_requests": [],
        "screenshot_base64": "iVBORw0KGgo=",
    }

    class FakeProc:
        stdout = json.dumps(fake_payload)
        stderr = ""
        returncode = 0

    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: FakeProc())

    result = sandbox.run_sandbox_inspection("https://example.com", resolver=resolver)
    assert result["ok"] is True
    assert result["final_url"] == "https://example.com/"
    assert result["page_title"] == "Example Domain"
    assert result["download_attempts"] == []
