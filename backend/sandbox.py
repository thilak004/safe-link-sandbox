"""Host-side launcher for the isolated Playwright Docker sandbox.

Safety guarantees:
- If Docker isolation is unavailable, REFUSE to open the URL (never fall back to host Playwright).
- Validates URL and DNS resolution on the host side before invoking Docker, and the worker
  validates again for every request, redirect, and subresource inside the container.
- No host volume mounts, no Docker socket, no secrets/env vars passed into the container.
- Non-root user, read-only rootfs, memory/CPU/PID limits, hard timeout.
"""

import ipaddress
import json
import os
import shutil
import socket
import subprocess
from pathlib import Path
from typing import Callable, List, Optional, Tuple
from urllib.parse import urlparse

SANDBOX_IMAGE = "safelink-sandbox:latest"
SANDBOX_NETWORK = "safelink-sandbox-net"
SECCOMP_PROFILE_PATH = Path(__file__).resolve().parent.parent / "sandbox" / "seccomp_profile.json"
DOCKER_TIMEOUT_SECONDS = 30

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
}

BLOCKED_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),       # Unspecified / "this network"
    ipaddress.ip_network("10.0.0.0/8"),      # Private RFC1918
    ipaddress.ip_network("100.64.0.0/10"),   # Carrier-grade NAT
    ipaddress.ip_network("127.0.0.0/8"),     # Loopback
    ipaddress.ip_network("169.254.0.0/16"),  # Link-local & cloud metadata (169.254.169.254)
    ipaddress.ip_network("172.16.0.0/12"),   # Private RFC1918
    ipaddress.ip_network("192.168.0.0/16"),  # Private RFC1918
    ipaddress.ip_network("224.0.0.0/4"),     # Multicast
    ipaddress.ip_network("240.0.0.0/4"),     # Reserved
    ipaddress.ip_network("::/128"),          # IPv6 unspecified
    ipaddress.ip_network("::1/128"),         # IPv6 loopback
    ipaddress.ip_network("fc00::/7"),        # IPv6 unique local (private)
    ipaddress.ip_network("fe80::/10"),       # IPv6 link-local
    ipaddress.ip_network("ff00::/8"),        # IPv6 multicast
    ipaddress.ip_network("fd00:ec2::254/128"),  # AWS IPv6 instance metadata
]


def is_ip_blocked(raw_ip: str) -> bool:
    """Return True if raw_ip belongs to any blocked range (handles IPv4-mapped IPv6)."""
    ip = ipaddress.ip_address(raw_ip)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return any(ip in net for net in BLOCKED_NETWORKS)


def is_hostname_blocked(hostname: str) -> bool:
    host = hostname.strip().lower().rstrip(".")
    if not host:
        return True
    return host in BLOCKED_HOSTNAMES or host.endswith(".localhost") or host.endswith(".internal")


def default_dns_resolver(hostname: str) -> List[str]:
    infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    return list({info[4][0] for info in infos})


def validate_url_target(
    url: str,
    resolver: Callable[[str], List[str]] = default_dns_resolver,
) -> Tuple[bool, str]:
    """Validate scheme, hostname, and every resolved IP address before opening a URL."""
    parsed = urlparse(url.strip())
    if parsed.scheme.lower() not in {"http", "https"}:
        return False, "Only http:// and https:// URLs may be inspected."

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if is_hostname_blocked(hostname):
        return False, f"Blocked address or hostname: {hostname}"

    try:
        if is_ip_blocked(hostname):
            return False, f"Blocked IP address: {hostname}"
        return True, "ok"
    except ValueError:
        pass

    try:
        resolved_ips = resolver(hostname)
    except OSError:
        return False, f"DNS resolution failed for: {hostname}"

    if not resolved_ips:
        return False, f"No DNS records returned for: {hostname}"

    for ip_str in resolved_ips:
        try:
            if is_ip_blocked(ip_str):
                return False, f"Blocked resolved IP {ip_str} for hostname {hostname}"
        except ValueError:
            return False, f"Invalid resolved IP for hostname {hostname}"

    return True, "ok"


def find_docker_binary() -> Optional[str]:
    """Locate the docker CLI binary, including the default Windows install path."""
    docker_bin = shutil.which("docker")
    if docker_bin:
        return docker_bin

    if os.name == "nt":
        default_win = Path(r"C:\Program Files\Docker\Docker\resources\bin\docker.exe")
        if default_win.is_file():
            return str(default_win)

    return None


def is_docker_available() -> bool:
    """Return True only when Docker CLI is installed and the daemon responds."""
    docker_bin = find_docker_binary()
    if not docker_bin:
        return False
    try:
        proc = subprocess.run(
            [docker_bin, "info"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def build_docker_command(target_url: str, docker_bin: str = "docker") -> List[str]:
    """Build the hardened, disposable `docker run` command (no mounts, no secrets, no socket)."""
    cmd = [
        docker_bin,
        "run",
        "--rm",
        "--read-only",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
        "--tmpfs", "/home/sandbox:rw,noexec,nosuid,size=64m,uid=1001,gid=1001",
        "--shm-size=256m",
        "--user", "1001:1001",
        "--cap-drop", "ALL",
        "--cap-add", "SYS_CHROOT",
        "--security-opt", "no-new-privileges",
    ]
    if SECCOMP_PROFILE_PATH.is_file():
        cmd.extend(["--security-opt", f"seccomp={SECCOMP_PROFILE_PATH}"])
    cmd.extend([
        "--memory=512m",
        "--cpus=1.0",
        "--pids-limit=128",
        "--network", SANDBOX_NETWORK,
        SANDBOX_IMAGE,
        target_url,
    ])
    return cmd


def run_sandbox_inspection(
    target_url: str,
    resolver: Callable[[str], List[str]] = default_dns_resolver,
) -> dict:
    """Run Playwright inside a disposable Docker container; refuse if isolation is unavailable."""
    allowed, reason = validate_url_target(target_url, resolver=resolver)
    if not allowed:
        return {
            "ok": False,
            "verdict": "unable_to_verify",
            "reason": reason,
        }

    docker_bin = find_docker_binary()
    if not docker_bin or not is_docker_available():
        return {
            "ok": False,
            "verdict": "unable_to_verify",
            "reason": "Docker isolation is unavailable. Refusing to open the URL on the host.",
        }

    cmd = build_docker_command(target_url, docker_bin=docker_bin)

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=DOCKER_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "verdict": "unable_to_verify",
            "reason": "Disposable sandbox container timed out.",
        }
    except OSError:
        return {
            "ok": False,
            "verdict": "unable_to_verify",
            "reason": "Failed to launch Docker sandbox container.",
        }

    try:
        payload = json.loads(proc.stdout.strip() or "{}")
    except json.JSONDecodeError:
        return {
            "ok": False,
            "verdict": "unable_to_verify",
            "reason": "Sandbox container returned an unreadable response.",
        }

    if not payload.get("ok"):
        return {
            "ok": False,
            "verdict": "unable_to_verify",
            "reason": payload.get("error", "Sandbox inspection failed."),
            "redirects": payload.get("redirects", []),
            "download_attempts": payload.get("download_attempts", []),
            "blocked_requests": payload.get("blocked_requests", []),
        }

    return payload
