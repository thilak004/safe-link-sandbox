import base64
import json
import os
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import List
from urllib.parse import urlparse, urlunparse

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

import sandbox

# Load environment variables from .env (never commit .env to git)
PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")

MAX_URL_LENGTH = 2048
HISTORY_LIMIT = 20
FRONTEND_DIR = PROJECT_ROOT / "frontend"
DB_PATH = Path(__file__).resolve().parent / "scans.db"

VT_BASE_URL = "https://www.virustotal.com/api/v3"
VT_TIMEOUT_SECONDS = 10.0
VT_POLL_ATTEMPTS = 3
VT_POLL_INTERVAL_SECONDS = 3.0
VT_DANGEROUS_THRESHOLD = 3  # 3 or more malicious detections = Dangerous

app = FastAPI(title="Safe Link Analyzer API")

# Mock results used when DEMO_MODE=true (one example per verdict)
MOCK_RESULTS = {
    "https://example.com": {
        "verdict": "safe",
        "reasons": [
            "Uses HTTPS encryption.",
            "No suspicious keywords or deceptive characters were found in this simulated check.",
            "Reminder: No known threats does not guarantee full protection.",
        ],
    },
    "http://login-verify-account.example.com/update": {
        "verdict": "suspicious",
        "reasons": [
            "Uses HTTP instead of HTTPS.",
            "Contains phishing-related keywords (login, verify, account).",
            "Domain has multiple hyphenated words that resemble a fake sign-in page.",
        ],
    },
    "http://198.51.100.42/free-prize-claim": {
        "verdict": "dangerous",
        "reasons": [
            "Simulated threat intelligence flagged this link as unsafe.",
            "Uses a raw IP address instead of a recognizable domain name.",
            "Uses unencrypted HTTP with bait keywords (free, prize, claim).",
        ],
    },
    "https://timeout.example.invalid": {
        "verdict": "unable_to_verify",
        "reasons": [
            "Simulated check timed out before verification completed.",
            "Because the check did not finish, this link is marked Unable to verify.",
        ],
    },
}


class ScanRequest(BaseModel):
    url: str


class ScanResponse(BaseModel):
    id: int
    url: str
    verdict: str
    reasons: List[str]
    simulated: bool
    scanned_at: str


def is_demo_mode() -> bool:
    return os.getenv("DEMO_MODE", "true").strip().lower() in {"1", "true", "yes", "on"}


def get_vt_api_key() -> str:
    return os.getenv("VT_API_KEY", "").strip()


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """Create the scans table if it does not exist yet."""
    with get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                verdict TEXT NOT NULL,
                reasons TEXT NOT NULL,
                simulated INTEGER NOT NULL,
                scanned_at TEXT NOT NULL
            )
            """
        )
        conn.commit()


def strip_credentials_and_query(parsed) -> str:
    """Remove embedded user:pass@ credentials, query string, params, and fragment."""
    hostname = parsed.hostname.lower()
    if ":" in hostname and not hostname.startswith("["):
        hostname = f"[{hostname}]"

    netloc = hostname
    if parsed.port is not None:
        netloc = f"{hostname}:{parsed.port}"

    return urlunparse(
        (
            parsed.scheme.lower(),
            netloc,
            parsed.path,
            "",  # params
            "",  # query
            "",  # fragment
        )
    )


def validate_and_clean_url(raw_url: str) -> tuple[str, str]:
    """Validate URL format and return (sanitized_url, lookup_key)."""
    cleaned = raw_url.strip()

    if not cleaned:
        raise HTTPException(status_code=400, detail="Please enter a website URL.")

    if len(cleaned) > MAX_URL_LENGTH:
        raise HTTPException(
            status_code=400,
            detail=f"URL is too long. Maximum length is {MAX_URL_LENGTH} characters.",
        )

    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise HTTPException(
            status_code=400,
            detail="URL is malformed. It must not contain spaces or control characters.",
        )

    parsed = urlparse(cleaned)

    if parsed.scheme.lower() not in {"http", "https"}:
        raise HTTPException(
            status_code=400,
            detail="Only http:// and https:// URLs are allowed.",
        )

    if not parsed.hostname or "." not in parsed.hostname:
        raise HTTPException(
            status_code=400,
            detail="URL is malformed. Please include a valid domain name.",
        )

    # Strip credentials and query string before saving or sending externally
    sanitized_url = strip_credentials_and_query(parsed)

    # Normalize bare root URLs so https://example.com/ matches https://example.com
    if parsed.path in {"", "/"}:
        lookup_key = sanitized_url.rstrip("/")
    else:
        lookup_key = sanitized_url

    return sanitized_url, lookup_key


def get_mock_result(lookup_key: str) -> tuple[str, List[str]]:
    if lookup_key in MOCK_RESULTS:
        entry = MOCK_RESULTS[lookup_key]
        return entry["verdict"], list(entry["reasons"])

    return (
        "unable_to_verify",
        [
            "DEMO_MODE is enabled (simulated mode only).",
            "This URL is not in the mock example list, so it cannot be verified.",
        ],
    )


def map_vt_stats_to_verdict(status: str, stats: dict) -> tuple[str, List[str]]:
    """Map VirusTotal API v3 analysis status and stats to our app verdicts."""
    if status != "completed":
        label = status or "pending"
        return (
            "unable_to_verify",
            [
                f"VirusTotal analysis is still pending (status: {label}).",
                "Because the scan has not completed, this link is marked Unable to verify. Try again shortly.",
            ],
        )

    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    harmless = int(stats.get("harmless", 0) or 0)
    undetected = int(stats.get("undetected", 0) or 0)

    if malicious >= VT_DANGEROUS_THRESHOLD:
        return (
            "dangerous",
            [
                f"VirusTotal reported {malicious} malicious and {suspicious} suspicious detection(s).",
                "Multiple security engines flagged this link as dangerous.",
            ],
        )

    if malicious > 0 or suspicious > 0:
        return (
            "suspicious",
            [
                f"VirusTotal reported {malicious} malicious and {suspicious} suspicious detection(s).",
                "At least one security engine raised a warning for this link.",
            ],
        )

    if harmless + undetected > 0:
        return (
            "safe",
            [
                f"VirusTotal completed the scan with 0 malicious and 0 suspicious detections ({harmless} harmless, {undetected} undetected).",
                "Reminder: No known threats found does not guarantee full protection.",
            ],
        )

    return (
        "unable_to_verify",
        [
            "VirusTotal returned a completed status but no engine results were available.",
            "Because there is not enough data, this link is marked Unable to verify.",
        ],
    )


def vt_url_id(sanitized_url: str) -> str:
    """Return the VirusTotal API v3 base64url identifier (unpadded) for a URL."""
    return base64.urlsafe_b64encode(sanitized_url.encode("utf-8")).decode("ascii").rstrip("=")


def scan_with_virustotal(sanitized_url: str) -> tuple[str, List[str]]:
    """Look up a sanitized URL in VirusTotal API v3, submitting and briefly polling if needed."""
    api_key = get_vt_api_key()
    if not api_key:
        return (
            "unable_to_verify",
            [
                "VirusTotal API key (VT_API_KEY) is missing from .env.",
                "Add a valid key to .env or enable DEMO_MODE=true for simulated results.",
            ],
        )

    headers = {
        "x-apikey": api_key,
        "accept": "application/json",
    }

    try:
        with httpx.Client(timeout=VT_TIMEOUT_SECONDS) as client:
            # 1. Check for an existing completed VirusTotal report first (saves quota & avoids queueing)
            url_id = vt_url_id(sanitized_url)
            existing_resp = client.get(
                f"{VT_BASE_URL}/urls/{url_id}",
                headers=headers,
            )

            if existing_resp.status_code == 200:
                existing_attrs = existing_resp.json().get("data", {}).get("attributes", {})
                existing_stats = existing_attrs.get("last_analysis_stats") or {}
                if sum(int(v or 0) for v in existing_stats.values()) > 0:
                    return map_vt_stats_to_verdict("completed", existing_stats)
            elif existing_resp.status_code == 429:
                return (
                    "unable_to_verify",
                    [
                        "VirusTotal rate limit exceeded (HTTP 429).",
                        "Please wait a minute and try again.",
                    ],
                )
            elif existing_resp.status_code in {401, 403}:
                return (
                    "unable_to_verify",
                    [
                        "VirusTotal rejected the API key or access was denied.",
                        "Please check VT_API_KEY in your .env file.",
                    ],
                )
            # If 404 or no stats yet, proceed to submit the URL for analysis.

            # 2. Submit the sanitized URL (POST /api/v3/urls)
            submit_resp = client.post(
                f"{VT_BASE_URL}/urls",
                headers=headers,
                data={"url": sanitized_url},
            )

            if submit_resp.status_code == 429:
                return (
                    "unable_to_verify",
                    [
                        "VirusTotal rate limit exceeded (HTTP 429).",
                        "Please wait a minute and try again.",
                    ],
                )
            if submit_resp.status_code in {401, 403}:
                return (
                    "unable_to_verify",
                    [
                        "VirusTotal rejected the API key or access was denied.",
                        "Please check VT_API_KEY in your .env file.",
                    ],
                )
            if submit_resp.status_code >= 400:
                return (
                    "unable_to_verify",
                    [
                        f"VirusTotal submission failed (HTTP {submit_resp.status_code}).",
                        "Because the check failed, this link is marked Unable to verify.",
                    ],
                )

            submit_data = submit_resp.json()
            analysis_id = submit_data.get("data", {}).get("id")
            if not analysis_id:
                return (
                    "unable_to_verify",
                    [
                        "VirusTotal did not return an analysis ID.",
                        "Because the check could not be completed, this link is marked Unable to verify.",
                    ],
                )

            # 3. Poll the analysis result briefly (GET /api/v3/analyses/{id})
            status = "queued"
            stats: dict = {}
            for attempt in range(VT_POLL_ATTEMPTS):
                analysis_resp = client.get(
                    f"{VT_BASE_URL}/analyses/{analysis_id}",
                    headers=headers,
                )

                if analysis_resp.status_code == 429:
                    return (
                        "unable_to_verify",
                        [
                            "VirusTotal rate limit exceeded while fetching results (HTTP 429).",
                            "Please wait a minute and try again.",
                        ],
                    )
                if analysis_resp.status_code in {401, 403}:
                    return (
                        "unable_to_verify",
                        [
                            "VirusTotal rejected the API key while fetching results.",
                            "Please check VT_API_KEY in your .env file.",
                        ],
                    )
                if analysis_resp.status_code >= 400:
                    return (
                        "unable_to_verify",
                        [
                            f"VirusTotal analysis lookup failed (HTTP {analysis_resp.status_code}).",
                            "Because the check failed, this link is marked Unable to verify.",
                        ],
                    )

                analysis_data = analysis_resp.json()
                attributes = analysis_data.get("data", {}).get("attributes", {})
                status = str(attributes.get("status", "")).lower()
                stats = attributes.get("stats") or {}

                if status == "completed":
                    return map_vt_stats_to_verdict(status, stats)

                if attempt < VT_POLL_ATTEMPTS - 1:
                    time.sleep(VT_POLL_INTERVAL_SECONDS)

            return map_vt_stats_to_verdict(status, stats)

    except httpx.TimeoutException:
        return (
            "unable_to_verify",
            [
                "The request to VirusTotal timed out.",
                "Because the check timed out, this link is marked Unable to verify.",
            ],
        )
    except (httpx.RequestError, ValueError):
        return (
            "unable_to_verify",
            [
                "Could not complete the check with VirusTotal due to a network or response error.",
                "Because the check failed, this link is marked Unable to verify.",
            ],
        )


def save_scan(url: str, verdict: str, reasons: List[str], simulated: bool, scanned_at: str) -> int:
    """Save a scan using a parameterized INSERT query and return its row id."""
    with get_connection() as conn:
        cursor = conn.execute(
            """
            INSERT INTO scans (url, verdict, reasons, simulated, scanned_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (url, verdict, json.dumps(reasons), int(simulated), scanned_at),
        )
        conn.commit()
        return cursor.lastrowid


def fetch_recent_scans(limit: int = HISTORY_LIMIT) -> List[dict]:
    """Return the latest scans using a parameterized SELECT query."""
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT id, url, verdict, reasons, simulated, scanned_at
            FROM scans
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

    results = []
    for row in rows:
        results.append(
            {
                "id": row["id"],
                "url": row["url"],
                "verdict": row["verdict"],
                "reasons": json.loads(row["reasons"]),
                "simulated": bool(row["simulated"]),
                "scanned_at": row["scanned_at"],
            }
        )
    return results


def _summarize_redirect_risk(initial_url: str, final_url: str, redirects: List[str]) -> List[str]:
    """Return plain-language warnings for suspicious redirect behavior."""
    warnings: List[str] = []
    if len(redirects) >= 3:
        warnings.append(f"Browser followed {len(redirects)} redirects before reaching the final page.")

    start_host = (urlparse(initial_url).hostname or "").lower()
    final_host = (urlparse(final_url).hostname or "").lower()
    if start_host and final_host and start_host != final_host:
        warnings.append(f"Link redirected to a different domain ({final_host}).")
    return warnings


def combine_findings(
    initial_url: str,
    vt_verdict: str,
    vt_reasons: List[str],
    sandbox_result: dict,
) -> tuple[str, List[str]]:
    """Combine VirusTotal reputation and Playwright sandbox findings into one verdict.

    Documented rules (highest severity wins; missing data NEVER becomes Safe):
    1. DANGEROUS:
       - VirusTotal verdict is 'dangerous' (3 or more malicious detections).
    2. SUSPICIOUS:
       - VirusTotal verdict is 'suspicious' (any malicious or suspicious detection), OR
       - Browser saw any download attempt, OR
       - Browser saw password fields on an unencrypted HTTP page, OR
       - Browser blocked a request to a local/private/metadata address, OR
       - Browser followed 3+ redirects or redirected to a different domain.
    3. UNABLE TO VERIFY:
       - VirusTotal check did not complete (missing key, pending, rate limit, timeout, error), OR
       - Browser sandbox check did not complete (Docker unavailable, timeout, blocked, error).
    4. SAFE ('No known threats found'):
       - BOTH VirusTotal and browser sandbox completed with zero warnings above.
    """
    reasons: List[str] = list(vt_reasons)
    is_dangerous = vt_verdict == "dangerous"
    is_suspicious = vt_verdict == "suspicious"
    missing_data = vt_verdict == "unable_to_verify"

    if not sandbox_result.get("ok"):
        missing_data = True
        sb_reason = sandbox_result.get("reason", "Browser sandbox inspection did not complete.")
        reasons.append(f"Browser check: {sb_reason}")
    else:
        final_url = sandbox_result.get("final_url") or initial_url
        redirects = sandbox_result.get("redirects") or []
        password_fields = int(sandbox_result.get("password_fields", 0) or 0)
        download_attempts = sandbox_result.get("download_attempts") or []
        blocked_requests = sandbox_result.get("blocked_requests") or []

        if download_attempts:
            is_suspicious = True
            reasons.append(
                f"Browser check: Blocked {len(download_attempts)} unexpected download attempt(s)."
            )

        if password_fields > 0 and urlparse(final_url).scheme.lower() == "http":
            is_suspicious = True
            reasons.append(
                f"Browser check: Found {password_fields} password field(s) on an unencrypted HTTP page."
            )
        elif password_fields > 0:
            reasons.append(
                f"Browser check: Found {password_fields} password field(s) (verify the site domain before signing in)."
            )

        if blocked_requests:
            is_suspicious = True
            reasons.append(
                f"Browser check: Blocked {len(blocked_requests)} request(s) to private, local, or metadata addresses."
            )

        redirect_warnings = _summarize_redirect_risk(initial_url, final_url, redirects)
        if redirect_warnings:
            is_suspicious = True
            for warning in redirect_warnings:
                reasons.append(f"Browser check: {warning}")
        elif redirects:
            reasons.append(f"Browser check: Followed {len(redirects)} same-domain redirect(s).")
        else:
            reasons.append("Browser check: Completed without redirects, downloads, or blocked requests.")

    if is_dangerous:
        return "dangerous", reasons
    if is_suspicious:
        return "suspicious", reasons
    if missing_data:
        return "unable_to_verify", reasons
    return "safe", reasons


@app.post("/api/scan", response_model=ScanResponse)
def scan_url(payload: ScanRequest):
    sanitized_url, lookup_key = validate_and_clean_url(payload.url)
    simulated = is_demo_mode()

    if simulated:
        verdict, reasons = get_mock_result(lookup_key)
    else:
        vt_verdict, vt_reasons = scan_with_virustotal(sanitized_url)
        sandbox_result = sandbox.run_sandbox_inspection(sanitized_url)
        verdict, reasons = combine_findings(sanitized_url, vt_verdict, vt_reasons, sandbox_result)

    scanned_at = datetime.now(timezone.utc).isoformat()
    scan_id = save_scan(sanitized_url, verdict, reasons, simulated, scanned_at)

    return {
        "id": scan_id,
        "url": sanitized_url,
        "verdict": verdict,
        "reasons": reasons,
        "simulated": simulated,
        "scanned_at": scanned_at,
    }


@app.get("/api/history", response_model=List[ScanResponse])
def get_history():
    return fetch_recent_scans(HISTORY_LIMIT)


# Initialize SQLite database on startup
init_db()

# Serve the frontend folder at the root path (keep this after /api routes)
if FRONTEND_DIR.is_dir():
    app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")
