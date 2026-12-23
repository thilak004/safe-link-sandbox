# Safe Link Analyzer (Project CS06)

A beginner-friendly web app that helps users judge whether a URL may be dangerous **before** opening it. It combines **VirusTotal API v3** reputation checks with an isolated **Playwright-in-Docker** inspection worker and saves recent results in SQLite.

> **Disclaimer:** Safe Link Analyzer provides risk indicators only. **"No known threats found"** does **not** guarantee full protection. If any required check fails, times out, or is unavailable, the verdict is **"Unable to verify"** — never Safe.

---

## Status: Verified vs. Planned

### Verified working (tested locally)
- **Responsive single-page UI** (`frontend/`): URL input, Analyze button, loading spinner, verdict badge (color + icon + text), non-clickable URL display via `textContent` (no `innerHTML`), top mode banner, and latest-20 scan history list.
- **FastAPI backend** (`backend/main.py`): serves the frontend, `POST /api/scan`, and `GET /api/history` with strict URL validation (`http`/`https` only, ≤ 2048 chars, rejects malformed/space/control-character URLs).
- **SQLite persistence** (`backend/scans.db`): stores `(id, url, verdict, reasons JSON, simulated, scanned_at)` with parameterized queries; returns latest 20 scans newest first.
- **URL sanitization**: strips embedded credentials (`user:pass@`), query strings (`?...`), params, and fragments (`#...`) before saving or sending to VirusTotal.
- **VirusTotal API v3 & verdict-combiner logic**: handles missing key, `queued`/`in-progress` status, HTTP `429` rate limits, `401`/`403`, `500`, timeouts, and `DEMO_MODE` toggle (verified with offline mocks).
- **SSRF / isolation guardrails**: blocks loopback, private RFC1918, CGNAT, link-local, cloud metadata (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`), and IPv4-mapped IPv6 addresses including after DNS resolution; refuses to open URLs when Docker is unavailable.
- **Automated tests**: `70 passed` via `python -m pytest backend -v` (offline mocks and local fixtures; no live malware sites).

### Planned / Not yet live-verified
- **Live VirusTotal API v3 calls** with a real `VT_API_KEY` (implemented and mock-tested, not run against the live API on this machine).
- **Live Playwright-in-Docker container runs** (Docker is not installed in this environment; `sandbox/Dockerfile` and `sandbox/worker.py` are written, and the host refuses to open URLs until Docker is available).
- **Linux/WSL2 network-level firewall rules** (`iptables` / `ip6tables` egress drops documented in `sandbox/Dockerfile`).
- **UI display of sandbox artifacts** (screenshot preview, redirect chain, and download-attempt details inside the result card).
- **Automatic polling** for pending (`queued` / `in-progress`) VirusTotal analyses.
- **App-level rate limiting & authentication** for public deployment.
- **Cleanup of legacy Flask files** (`app.py`, `templates/`, `static/`, root `script.js`), left untouched from the initial repo.

---

## Project Structure

```text
safelinkanalyzer/
├── frontend/
│   ├── index.html          # Single-page UI
│   ├── style.css           # Responsive styles & verdict colors
│   └── script.js           # Safe DOM updates (textContent only) & API calls
├── backend/
│   ├── main.py             # FastAPI app, SQLite, VirusTotal v3, verdict rules
│   ├── sandbox.py          # Host-side Docker launcher & SSRF/DNS validator
│   ├── requirements.txt    # Python dependencies
│   ├── test_main.py        # API, SQLite, VT, and combiner pytest suite
│   └── test_sandbox.py     # Blocked-address & isolation pytest suite
├── sandbox/
│   ├── Dockerfile          # Non-root disposable Playwright container
│   └── worker.py           # In-container Playwright inspector (sandbox ON)
├── .env.example            # Safe config template (no real secrets)
├── .gitignore              # Ignores .env, *.db, caches
└── README.md
```

---

## Setup & Run Steps

### 1. Install dependencies
```powershell
python -m pip install -r backend/requirements.txt
```

### 2. Configure environment (optional for Demo Mode)
By default, `DEMO_MODE=true` is enabled so the app runs safely without an API key or Docker.

To enable live VirusTotal checks:
```powershell
Copy-Item .env.example .env
```
Edit `.env`:
```env
DEMO_MODE=false
VT_API_KEY=your_actual_virustotal_api_key
```
Never commit `.env` (it is listed in `.gitignore`).

### 3. Run the app
```powershell
python -m uvicorn main:app --app-dir backend --host 127.0.0.1 --port 8000 --reload
```
- Web UI: http://127.0.0.1:8000
- Interactive API docs: http://127.0.0.1:8000/docs

### 4. Run the test suite
```powershell
python -m pytest backend -v
```

### 5. Build the Docker sandbox (planned — requires Docker installed)
```powershell
docker build -t safelink-sandbox:latest ./sandbox
docker network create --driver bridge safelink-sandbox-net
```
On a Linux/WSL2 host, also apply the `iptables` / `ip6tables` rules noted in `sandbox/Dockerfile` to enforce blocking of private, loopback, link-local, and metadata addresses at the network level.

---

## Architecture

```mermaid
flowchart LR
    U["User Browser (frontend/)"] -->|POST /api/scan| API["FastAPI Backend (backend/main.py)"]
    U -->|GET /api/history| API
    API -->|Validate + Strip credentials/query| VAL["URL Sanitizer"]
    VAL -->|DEMO_MODE=true| MOCK["Mock Examples"]
    VAL -->|DEMO_MODE=false| VT["VirusTotal API v3"]
    VAL -->|DEMO_MODE=false| SB["backend/sandbox.py"]
    SB -.->|"Docker available only"| DK["Disposable Container (sandbox/worker.py)"]
    MOCK --> COMB["Verdict Combiner"]
    VT --> COMB
    SB --> COMB
    COMB -->|Parameterized INSERT| DB[("SQLite (scans.db)")]
    COMB --> U
```

### Verdict Combination Rules
Highest severity wins, and **missing data never becomes Safe**:

| Verdict | UI Label | Trigger |
|---|---|---|
| `dangerous` | **Dangerous** | VirusTotal reports `3+` malicious detections |
| `suspicious` | **Suspicious** | Any VT malicious/suspicious detection, OR browser sees download attempts, password fields on HTTP, blocked private/metadata subresources, `3+` redirects, or cross-domain redirect |
| `unable_to_verify` | **Unable to verify** | VT check incomplete (missing key, pending, 429, timeout, error) OR browser sandbox did not complete (Docker unavailable, blocked target, timeout, error) |
| `safe` | **No known threats found** | Both VT and browser sandbox completed with zero warnings |

---

## Limitations
- Cannot guarantee a website is completely safe — new phishing pages may have zero detections.
- Docker is not installed on the current development machine, so live browser inspection safely refuses to open URLs.
- VirusTotal free/public API keys have strict rate limits (commonly 4 requests/minute); new URLs may return `Unable to verify` while pending.
- No login system, user accounts, or rate limiting on the FastAPI endpoints yet.

---

## Privacy Note
- When `DEMO_MODE=false`, submitted URLs are sent to **VirusTotal API v3** (`POST https://www.virustotal.com/api/v3/urls`) so security engines can evaluate them.
- Before saving to SQLite or sending to VirusTotal, the backend strips embedded **credentials** (`user:pass@`), **query strings** (`?...`), params, and **fragments** (`#...`).
- Do **not** submit private intranet links or URLs containing sensitive tokens/paths, as VirusTotal submissions may be shared with the security community.
- In `DEMO_MODE=true`, nothing leaves your computer.

---

## 3-Minute Demo Script

- **0:00 – 0:30 | Problem & Banner:** Open http://127.0.0.1:8000. Explain that suspicious links often trick people into clicking before checking. Point out the yellow **Simulated results** banner so the audience knows demo mode uses mock data.
- **0:30 – 1:15 | Verdict Walkthrough:** Click each of the 4 example buttons:
  1. **Safe example** → green, **No known threats found** (point out the disclaimer: never claims full protection).
  2. **Suspicious example** → amber, **Suspicious** with plain reasons.
  3. **Dangerous example** → red, **Dangerous** with plain reasons.
  4. **Unable to verify example** → slate, **Unable to verify** (missing/timed-out checks never default to Safe).
- **1:15 – 1:50 | Safety & Privacy:** Enter `https://alice:secret@example.com/login?token=abc#frag` (or a script tag in the URL). Show that:
  - credentials, query strings, and fragments are stripped before saving,
  - the URL is rendered as harmless plain text (`textContent`), never clickable.
  Refresh the page to show the latest 20 scans persist in SQLite.
- **1:50 – 2:30 | Architecture & Guardrails:** Briefly show `backend/main.py` (VirusTotal v3 + `combine_findings` rules) and `backend/sandbox.py` (SSRF/DNS blocker + hardened disposable Docker command; refuses to run when Docker is missing).
- **2:30 – 3:00 | Automated Validation & Next Steps:** Run `python -m pytest backend -v` showing **70 passing offline tests** covering invalid URLs, redirects, private/metadata IPs, timeouts, and API failures. Close by noting live Docker execution and live VT API testing as planned next steps.

---

## Slide Outline

1. **Empathize**
   - Who: everyday students, employees, and non-technical users receiving links via email/SMS/chat.
   - Pain point: hard to tell if a link is safe without clicking it; technical threat reports are confusing.
   - Need: quick, plain-language warning signs with honest uncertainty.
2. **Ideate**
   - Combine two complementary checks: reputation (VirusTotal API v3) + isolated browser behavior (Playwright in Docker).
   - Design fail-safe verdicts: **No known threats found**, **Suspicious**, **Dangerous**, **Unable to verify**.
   - Keep a **DEMO_MODE** switch so anyone can learn and test without API keys or malware risk.
3. **Design**
   - Responsive single-page UI with color + icon + text for accessibility.
   - Security-by-design: never render analyzed URLs as clickable links, use `textContent` (prevent XSS), strip credentials/query strings before saving or sharing, keep API keys in `.env`.
   - Sandbox isolation: non-root Docker container, Chromium sandbox on, no host mounts, no secrets, no Docker socket, DNS-resolved SSRF blocking.
4. **Prototype**
   - `frontend/`: HTML/CSS/JS connected to FastAPI.
   - `backend/main.py`: FastAPI API, SQLite history (latest 20), VirusTotal v3 client, documented verdict combiner.
   - `sandbox/`: `Dockerfile` + `worker.py` (ready to build once Docker is installed) and `backend/sandbox.py` launcher with refusal-on-missing-Docker fallback.
5. **Technical Validation**
   - `70 passed` pytest tests using offline mocks and local fixtures (no live malware sites).
   - Covered: valid/invalid/overlong URLs, credential/query stripping, SQLite JSON storage & 20-item cap, VT verdict mapping, pending/429/500/timeout handling, 20+ blocked local/private/metadata URLs, post-DNS private IP blocking, missing-data-never-Safe rule, cross-domain redirects, download/password detection, and Docker refusal fallback.
   - Remaining validation (planned): live VT API run with a real key, live Docker container build + Linux/WSL2 `iptables` egress tests, and UI display for sandbox screenshots/redirects.
