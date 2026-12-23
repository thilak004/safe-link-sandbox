"""Playwright worker that runs ONLY inside the disposable Docker container.

Collects:
- final_url
- redirects
- page_title
- screenshot_base64 (PNG, returned over stdout JSON — never saved to disk)
- password_fields (count of input[type="password"])
- download_attempts (immediately cancelled, never saved or executed)

Security:
- Chromium sandbox stays ON (chromium_sandbox=True, no --no-sandbox flag).
- Every request (initial navigation, every redirect, every subresource) is checked
  against blocked IP/host ranges AFTER DNS resolution before it is allowed.
"""

import base64
import ipaddress
import json
import socket
import sys
from typing import Callable, List, Tuple
from urllib.parse import urlparse

from playwright.sync_api import sync_playwright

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
    ipaddress.ip_network("169.254.0.0/16"),  # Link-local & AWS/Azure/GCP metadata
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

PAGE_TIMEOUT_MS = 15_000


def is_ip_blocked(raw_ip: str) -> bool:
    """Return True if the IP is loopback, private, link-local, metadata, or reserved."""
    ip = ipaddress.ip_address(raw_ip)

    # Unwrap IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    return any(ip in net for net in BLOCKED_NETWORKS)


def is_hostname_blocked(hostname: str) -> bool:
    host = hostname.strip().lower().rstrip(".")
    if not host:
        return True
    if host in BLOCKED_HOSTNAMES or host.endswith(".localhost") or host.endswith(".internal"):
        return True
    return False


def default_dns_resolver(hostname: str) -> List[str]:
    infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    return list({info[4][0] for info in infos})


def validate_url_after_dns(
    url: str,
    resolver: Callable[[str], List[str]] = default_dns_resolver,
) -> Tuple[bool, str]:
    """Check scheme, hostname, and every resolved IP against blocked ranges."""
    parsed = urlparse(url)
    if parsed.scheme.lower() not in {"http", "https"}:
        return False, f"Blocked non-http(s) scheme: {parsed.scheme}"

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if is_hostname_blocked(hostname):
        return False, f"Blocked hostname: {hostname}"

    # If hostname is already a literal IP, check it directly
    try:
        if is_ip_blocked(hostname):
            return False, f"Blocked IP address: {hostname}"
        return True, "ok"
    except ValueError:
        pass

    # Resolve DNS and verify EVERY returned IP
    try:
        resolved_ips = resolver(hostname)
    except OSError:
        return False, f"DNS resolution failed for: {hostname}"

    if not resolved_ips:
        return False, f"No DNS records found for: {hostname}"

    for ip_str in resolved_ips:
        try:
            if is_ip_blocked(ip_str):
                return False, f"Blocked resolved IP {ip_str} for hostname {hostname}"
        except ValueError:
            return False, f"Invalid resolved IP for hostname {hostname}"

    return True, "ok"


def inspect_url(target_url: str) -> dict:
    allowed, reason = validate_url_after_dns(target_url)
    if not allowed:
        return {"ok": False, "error": reason}

    redirects: List[str] = []
    blocked_requests: List[str] = []
    download_attempts: List[dict] = []

    with sync_playwright() as p:
        # Chromium sandbox MUST remain enabled (do NOT pass --no-sandbox)
        browser = p.chromium.launch(
            headless=True,
            chromium_sandbox=True,
            args=["--disable-dev-shm-usage"],
        )
        context = browser.new_context(
            accept_downloads=False,
            ignore_https_errors=False,
            viewport={"width": 1280, "height": 720},
        )
        page = context.new_page()

        # Block any request (main document, redirects, subresources) resolving to private/local/metadata IPs
        def handle_route(route):
            req_url = route.request.url
            ok, block_reason = validate_url_after_dns(req_url)
            if not ok:
                blocked_requests.append(f"{req_url} ({block_reason})")
                route.abort("blockedbyclient")
                return
            route.continue_()

        context.route("**/*", handle_route)

        # Record redirects observed on the main frame
        def handle_response(response):
            if response.request.is_navigation_request() and 300 <= response.status < 400:
                location = response.headers.get("location")
                if location:
                    redirects.append(location)

        page.on("response", handle_response)

        # Never save or run downloads — cancel immediately and record metadata only
        def handle_download(download):
            download_attempts.append(
                {
                    "url": download.url,
                    "suggested_filename": download.suggested_filename,
                }
            )
            try:
                download.cancel()
            except Exception:
                pass

        page.on("download", handle_download)

        try:
            page.goto(target_url, wait_until="domcontentloaded", timeout=PAGE_TIMEOUT_MS)
            final_url = page.url
            title = page.title()
            password_fields = page.locator('input[type="password"]').count()
            screenshot_bytes = page.screenshot(type="png", full_page=False)
            screenshot_b64 = base64.b64encode(screenshot_bytes).decode("ascii")
        except Exception as exc:
            return {
                "ok": False,
                "error": f"Page load failed or timed out: {exc}",
                "redirects": redirects,
                "blocked_requests": blocked_requests,
                "download_attempts": download_attempts,
            }
        finally:
            context.close()
            browser.close()

    return {
        "ok": True,
        "final_url": final_url,
        "redirects": redirects,
        "page_title": title,
        "password_fields": password_fields,
        "download_attempts": download_attempts,
        "blocked_requests": blocked_requests,
        "screenshot_base64": screenshot_b64,
    }


def main() -> int:
    if len(sys.argv) != 2:
        print(json.dumps({"ok": False, "error": "Expected exactly one URL argument."}))
        return 1

    result = inspect_url(sys.argv[1])
    print(json.dumps(result))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
