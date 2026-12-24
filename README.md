# Secure Web Scanner

A Python web security auditing application that combines a bounded crawler, passive security checks, a FastAPI REST service, persistent scan history, and an interactive browser dashboard.

This is a portfolio and educational project, intended for **local use against websites you own or are explicitly authorized to audit**. It is not an exploitation framework, a comprehensive penetration test, or a hosted multi-user service.

## Features

- Inspect up to five pages on one explicitly allowed public hostname.
- Analyze HTTP responses for transport configuration, TLS certificate verification, selected security headers, cookie flags, form submission over HTTP, broken/removed pages, and server-identification headers.
- Group findings by severity and category with evidence and remediation suggestions.
- Persist live and fictional demo scan reports in PostgreSQL when using Docker Compose.
- Retrieve scan history and download JSON reports with REST endpoints.
- Review severity distribution, page coverage, and filter findings in the dashboard.
- Try a realistic, deterministic demo without making network requests.
- Run unit, API, and optional PostgreSQL integration tests with Pytest.

## Architecture

```mermaid
flowchart LR
    UI[Browser dashboard] --> API[FastAPI REST API]
    API --> SCAN[Bounded Python crawler]
    SCAN --> CHECK[Passive checks]
    API --> DB[(PostgreSQL)]
    API --> DEMO[Offline demo fixture]
```

## Run with Docker (recommended)

Install Docker Desktop and start it. Open a terminal in this project's directory.

On Windows PowerShell:

```powershell
Copy-Item .env.example .env
```

On macOS/Linux:

```bash
cp .env.example .env
```

Edit `.env` and replace the example database password with a new local alphanumeric password. To enable live scans, optionally set `SCAN_ALLOWED_HOSTS` to comma-separated exact public hostnames you own or are authorized to audit. Leave it blank to use offline demo mode.

```bash
docker compose up --build
```

Open **http://localhost:8000** and click **Try a sample audit**. Interactive API documentation is at http://localhost:8000/docs.

PostgreSQL is attached as a separate container with a persistent volume. Stop the application with `docker compose down` (without `-v` to retain scan history).

## Run locally without Docker

Python 3.12 is recommended. This mode uses SQLite for convenience unless `DATABASE_URL` points to PostgreSQL.

```powershell
py -3.12 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

On macOS/Linux, create the environment with `python3.12 -m venv .venv` and activate with `source .venv/bin/activate`. For authorized live use set `SCAN_ALLOWED_HOSTS` in your terminal before starting the server; e.g. in PowerShell, `$env:SCAN_ALLOWED_HOSTS="your-authorized-domain.example"`. Replace the illustrative hostname with your own authorized public hostname.

## Checks

| Check | Implementation | Interpretation |
| --- | --- | --- |
| HTTPS and TLS | Inspect final URL; verify TLS certificate during connection | HTTP and certificate errors are transport concerns. |
| Security headers | HSTS, CSP, framing policy, nosniff, Referrer-Policy | Header presence and selected basic values only; not a full policy analysis. |
| Cookie flags | Inspect multiple Set-Cookie headers for Secure, HttpOnly, SameSite | Flags depend on cookie purpose; values are never persisted. |
| Response headers | Review names and flag wildcard CORS | Wildcard access can be intentional for public resources. |
| Form HTTPS | Parse form actions, resolving relative URLs, without submitting forms | HTTP actions may expose submitted data. |
| Broken links | Identify same-host crawled pages returning 404 or 410 | Limited crawl, not a complete link checker. |
| Server banner | Detect Server and X-Powered-By response headers | Informational observation; values are deliberately omitted. |

## REST API

| Method | Route | Purpose |
| --- | --- | --- |
| GET | `/api/health` | Confirm application storage mode |
| GET | `/api/config` | Read the configured allowed hosts |
| POST | `/api/demo` | Create and save an offline sample report |
| POST | `/api/scans` | Run and save an authorized live scan |
| GET | `/api/scans?limit=25` | List historical scans |
| GET | `/api/scans/{scan_id}` | Retrieve an individual scan report |
| GET | `/api/scans/{scan_id}/report` | Download the report as JSON |

Example offline demo, using PowerShell:

```powershell
Invoke-RestMethod -Method Post -Uri http://localhost:8000/api/demo
Invoke-RestMethod -Uri http://localhost:8000/api/scans
```

## Tests

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

The tests use a fictional fixture and mocked transport, so they do not scan live sites. The optional PostgreSQL round-trip integration test runs when `TEST_DATABASE_URL` is set to a dedicated test database. Tests do not require PostgreSQL otherwise.

## Project structure

```text
app/
  main.py            FastAPI app and REST endpoints
  scanner.py         URL scope, HTTP transport, crawler, security checks
  storage.py         PostgreSQL / SQLite persistence
  demo.py            Network-free demonstration data
  static/            HTML, CSS and JavaScript dashboard
tests/               Pytest scanner and API checks
Dockerfile           Python container
compose.yaml         Application and PostgreSQL services
requirements.txt     Runtime dependencies
requirements-dev.txt Testing dependencies
```

## Security and limitations

- Live scanning is disabled unless exact public hostnames are configured. The operator must also confirm permission. Only HTTP(S) GET requests are sent; no credential guessing, injection, form submission, or exploit attempts.
- The crawler uses same-host scope, validates every redirect, excludes query strings and obvious action paths, rejects private or non-global resolved addresses, and pins each outbound connection to a validated IP while checking TLS against the hostname.
- Crawl limits are five pages, two redirects per fetch, one second between requests, a 512 KB HTML body limit, and best-effort request/deadline timeouts. It does not execute JavaScript, send cookies, or authenticate. Network resolution and slow servers can extend runtime.
- GET requests can still have side effects on poorly designed sites; audit only with permission.
- Findings are heuristics. A clean report does not prove a website is secure; missing headers are not necessarily exploitable vulnerabilities. No overall "security score" is claimed.
- This is a single-user local MVP, not suitable for public hosting without authentication, authorization, worker/job controls, network egress policies, and further security review.

