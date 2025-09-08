# Red Team Recon Automation Toolkit — Technical Documentation

This document is the authoritative technical reference for the entire project. It covers architecture, workflows, APIs, data models, tool integrations, setup/operations, troubleshooting, and extensibility so that common questions can be answered locally without source diving.


## 1. Architecture Overview

- Backend: `Flask` API in `backend/app.py`, with subprocess fallbacks for most external tools to reduce Python dependency footprint. PDF export in `backend/pdf_export.py` using ReportLab.
- Frontend: Static single-page app in `frontend/` (`index.html`, `script.js`, `style.css`). Talks to backend via REST.
- Bundled tools: `backend/spiderfoot/` (SpiderFoot) and `backend/theHarvester/` are included; other tools are invoked if present in PATH.
- Outputs: Saved by the backend to `./outputs/<target>/` relative to the current working directory when you run the server.

Project structure (see also `README.md`):
```
.
├─ backend/
│  ├─ app.py               # Flask API server (entrypoint)
│  ├─ pdf_export.py        # ReportLab PDF generator
│  ├─ spiderfoot/          # Bundled SpiderFoot (selective modules used)
│  ├─ theHarvester/        # Used via subprocess when enabled
│  └─ .env                 # Secrets (not in git)
├─ frontend/
│  ├─ index.html           # UI
│  ├─ script.js            # Frontend logic
│  └─ style.css            # Styles
├─ requirements.txt
├─ README.md
└─ TECHNICAL_DOCUMENTATION.md (this file)
```


## 2. Setup and Running

Prerequisites:
- Python 3.10+
- Optional for richer results: `nmap`, `dnstwist`, `theHarvester`, `amass`, `gobuster`, `openssl` in PATH
- Optional API keys: Shodan, GitHub, Censys

Install (Windows PowerShell):
```powershell
python -m venv venv
venv\Scripts\Activate
pip install -r requirements.txt
copy backend\.env.example backend\.env  # if present, otherwise create backend/.env manually
```

Environment variables in `backend/.env` (loaded by `python-dotenv` in `backend/app.py`):
- `RECON_ALLOWED_KEY` — optional simple auth key (currently not enforced in code)
- `SHODAN_API_KEY` — for IP enrichment (Shodan)
- `GITHUB_TOKEN` — to raise GitHub API limits
- `CENSYS_ID`, `CENSYS_SECRET` — for Censys-related modules (not core path)
- `PORT` — Flask server port (default `5000`)

Run backend:
```powershell
python backend\app.py
# Server: http://localhost:5000
```

Run frontend:
- Open `frontend/index.html` directly, or
```powershell
# From frontend/
python -m http.server 8080
# Browse http://localhost:8080 and set Backend URL in Settings to http://localhost:5000
```

Outputs directory:
- The backend writes results to `./outputs/<target>/`. If you run `python backend/app.py` from the project root, that will be `outputs/` at the root.


## 3. Backend: Core Concepts and Pipeline

Backend entrypoint: `backend/app.py`

Key design:
- Minimal Python dependencies; most external capabilities use subprocess calls when possible. See `safe_import()` for dynamic import and graceful fallback behavior.
- Concurrency powered by `ThreadPoolExecutor` for DNS resolution, port scanning, OSINT, CVE, and Shodan lookups.
- Bounded timeouts by “recon type” and per-task timeouts to keep scans responsive.
- In-memory job store `JOBS`, `JOB_THREADS`, and `CANCELLED_JOBS` to track lifecycle.
- All results are saved as JSON and CSV snapshots via `save_output()`.

### 3.1 Recon Types and Configuration
Function: `get_scan_config(recon_type, services)`
- `quick`: fast; limited subdomains and ports; OSINT disabled; Shodan limited; lower thread counts and timeouts.
- `normal`: balanced; Sublist3r+crt.sh+bruteforce; TOP_PORTS; optional OSINT if enabled; Shodan enabled.
- `deep`: comprehensive; includes expanded port list, OSINT, typosquatting (`dnstwist`), broader limits.

The `services` map is provided by the UI to toggle features:
- `domainSubdomain`: subdomain enumeration
- `techFingerprint`: technology detection
- `portScan`: port scanning
- `employeeData`: OSINT (emails, GitHub, pastes)
- `cloudExposure`: S3 bucket exposure checks
- `cveMapping`: CVE mapping from detected tech and Shodan data

### 3.2 Scan Workflow (run_recon)
Function: `run_recon(target, options=None, job_id=None)` orchestrates the pipeline:
1) Normalize domain, initialize result envelope and timing.
2) WHOIS lookup: `whois` module with hard timeout; fallback to `whois` subprocess. Emails extracted from WHOIS are merged into `result.harvester.emails`.
3) Subdomain enumeration (if enabled):
   - Parallel sources: `Sublist3r` (subprocess), `crt.sh` JSON, small brute-force (`dns_bruteforce`) with `DEFAULT_WORDS`.
   - Deduplicate and cap by `max_subdomains` (varies by recon type).
4) Email harvesting (if enabled): `theHarvester` via subprocess; parse emails and additional host mentions; merge new hosts into subdomains if subdomain enumeration is on.
5) DNS resolution of all hosts (domain + subdomains) in parallel: `dnspython` if available, else `dig`, else `socket` fallback.
6) Port scanning (if enabled): native TCP connect scan via `simple_port_scan()` across discovered IPs and configured ports; banner grabbing per port.
7) Tech detection (if enabled): `builtwith.parse()` if available, else HTTP header–based guess.
8) OSINT (if enabled):
   - `github_search_code()` — GitHub API (if `GITHUB_TOKEN`), fallback to web search.
   - `pastebin_search()` — scrape search page and retrieve raw pastes.
9) Cloud exposure (if enabled): basic S3 bucket guess checks (`try_s3_bucket_guess`).
10) CVE mapping (if enabled): query `cve.circl.lu` API for detected software, and parse CVEs from Shodan data (if present) via `parse_shodan_cves()`.
11) Shodan lookup (if configured and enabled): host-level and service-level data collected and CVEs extracted.
12) Phishing vectors (deep/typosquatting enabled): MX records and `dnstwist` for candidate domains.
13) Optional bundled SpiderFoot subprocess (legacy path): only if `options.use_spiderfoot` is true; separate from enhancement.
14) Save output snapshots (JSON + CSV), compute summary, finalize status and durations.

Timeout and cancellation guards are applied between each stage. When cancelled/timed out, partial results are still saved and returned with appropriate status.

### 3.3 Tool Integrations and Fallbacks
- DNS resolution: `dns.resolver` -> `dig` -> `socket.gethostbyname()`
- WHOIS: `python-whois` thread w/ timeout -> `whois` subprocess
- Subdomains: `Sublist3r` subprocess -> `crt.sh` -> small brute-force wordlist
- Port scan: native socket connect with optional banner read; optional `nmap` helper available (not used by default pipeline)
- Tech fingerprint: `builtwith` parse -> HTTP headers
- OSINT: GitHub API/fallback HTML scrape, Pastebin scrape/raw fetch
- Cloud: check S3 bucket endpoints (`https://<name>.s3.amazonaws.com` and `https://s3.amazonaws.com/<name>`) for 200/403
- CVEs: `https://cve.circl.lu/api/search/<query>`; plus Shodan vulnerability parsing
- Shodan: via `shodan` Python package using `SHODAN_API_KEY`
- Typosquatting: `dnstwist --format json <domain>`
- SpiderFoot Enhancement: see 3.4
- Additional utilities (optional, not in core path): `run_nmap_subprocess()`, `run_amass_subprocess()`, `run_gobuster_subprocess()`, `check_ssl_certificate()`

### 3.4 SpiderFoot Enhancement Workflow
Endpoint: `POST /api/enhance/<job_id>`
- Purpose: After a base recon is finished, selectively run SpiderFoot modules to enrich results.
- Modules selection: `map_services_to_sf_modules(services)` currently returns a curated, keyless set such as `sfp_github`, `sfp_spider`, `sfp_dnsraw`, `sfp_webanalytics`, `sfp_dnszonexfer`, `sfp_archiveorg`.
- Seed injection: Subdomains, IPs, emails, ports, and detected technologies are injected to guide SpiderFoot.
- Execution: `run_spiderfoot_with_injection()` calls SpiderFoot (`sf.py`) with `-m <modules>` and parses resiliently:
  - Try parse JSON array output
  - Else extract JSON payload from logs
  - Else JSON-lines per line
  - Else fallback to raw line capture
- Post-processing: compute diffs (new subdomains, IPs, emails), correlations by host and event type, and a lightweight risk scoring. Extract extra GitHub/paste/leak URLs and analytics IDs.

The enhancement returns `results` including `modules_run`, `events_found`, `parsed_events` (bounded), `summary.by_type`, `diffs`, `correlations`, `risk`, and `enhancements` sections.


## 4. Backend: API Specification
All responses are JSON unless otherwise noted.

### 4.1 Health
`GET /api/health`
- Returns dependency and config status, timestamps.
- Example response keys: `dependencies.requests`, `dependencies.dns_resolver`, `config.shodan_configured`, etc.

### 4.2 Start Recon
`POST /api/recon`
- Body JSON:
```json
{
  "target": "example.com",
  "reconType": "quick|normal|deep",
  "services": {
    "domainSubdomain": true,
    "techFingerprint": true,
    "portScan": true,
    "employeeData": false,
    "cloudExposure": false,
    "cveMapping": false
  },
  "useSpiderfoot": false,
  "customWordlist": null
}
```
- Response:
```json
{ "success": true, "data": { "job_id": "<id>", "status": "started" } }
```

Notes:
- `GET /api/recon?target=...` is also supported (legacy), with fewer options.
- Jobs are executed in background threads; poll status via `/api/status/<job_id>`.

### 4.3 Job Status
`GET /api/status/<job_id>`
- Response includes job metadata and, when finished, `result` with the scan JSON. For running jobs, includes `current_duration_seconds` and `current_duration_formatted`.
- Final job `status` can be `completed`, `timeout`, `cancelled`, or `error`.

### 4.4 Stop a Running Scan
`POST /api/stop/<job_id>`
- Marks a job as cancelled and attempts a graceful stop. Partial results will be present in `result` when the thread exits.

### 4.5 List Jobs
`GET /api/jobs`
- Returns a summary map of all known jobs with `status`, `target`, `recon_type`, and `started`.

### 4.6 Tools Test
`GET /api/tools/test`
- Probes availability of subprocess tools (`whois`, `dnstwist`, `sublist3r`, `theHarvester`, `dig`) and Python modules (`requests`, `whois`, `dns.resolver`, `builtwith`, `shodan`, `sublist3r`).

### 4.7 PDF Export
`POST /api/export/pdf`
- Body JSON:
```json
{
  "target": "example.com",
  "results": { /* recon results JSON, or subset */ },
  "sf_enhanced": { /* optional SpiderFoot enhancement payload */ }
}
```
- Returns: `application/pdf` attachment built by `backend/pdf_export.py`.


## 5. Backend: Result Data Model
The full recon result (`job.result`) includes, at minimum:

Top-level fields (subset):
- `target` — normalized domain
- `recon_type` — `quick|normal|deep`
- `services_used` — echo of requested services map
- `timestamp`, `start_time`, `end_time`
- `duration_seconds`, `duration_formatted`
- `status` — `running|completed|timeout|cancelled`
- `summary` — counts and SpiderFoot status
- `output_files` — paths of saved JSON/CSV snapshots

Key collections:
- `whois` — dict, possibly including `domain_name`, `registrar`, `creation_date`, `expiration_date`, `name_servers`, `emails`, `nets`, `cidr`, or raw `whois` text if via subprocess
- `subdomains` — list of strings
- `hosts` — array of objects `{ hostname, ips[], open_ports[], services[] }` where `services` holds `"<port>:<banner>"` strings
- `tech` — map keyed by tested URL (e.g., `https://example.com`) either BuiltWith categories or `headers_guess`
- `github_hits` — array of `{ path, repository, url }` or links
- `paste_hits` — array of `{ url, snippet }`
- `s3_buckets` — array of `{ bucket, url, status }`
- `cves` — map of software name -> array of CVE objects; may also include a `Shodan` key with normalized CVEs `{ id, cvss?, summary, references[] }`
- `shodan` — map of `ip -> shodan host object`
- `phishing_vectors` — `{ mx_servers[], typosquat_domains[] }`
- `harvester` — `{ emails[], hosts[] }` from theHarvester
- `spiderfoot_events` — if subprocess SpiderFoot was used during base recon; enhancement results are stored separately in the job under `enhanced_results`

Enhancement result (`/api/enhance/<job_id>`):
- `results.modules_run` — list of SpiderFoot modules used
- `results.events_found` — count
- `results.targets_scanned` — list of targets used
- `results.parsed_events` — bounded list of SpiderFoot events (objects)
- `results.summary.by_type` and `results.summary.by_module`
- `results.diffs` — `new_subdomains[]`, `new_ips[]`, `new_emails[]`
- `results.correlations.by_host` and `results.correlations.by_type`
- `results.risk.overall` and `results.risk.per_host`
- `results.enhancements` — `extra_github[]`, `extra_pastebin[]`, `extra_breaches[]`, `extra_analytics[]`


## 6. Frontend: Modules and UX Flow
Frontend entry: `frontend/script.js`

Primary modules:
- `APIModule` — REST integration with backend, progress polling, enhancement trigger, PDF export call.
- `UIModule` — stateful UI manager: forms, modals, progress bar, tab navigation, results rendering trigger, exports dropdown.
- `DataModule` — renderers for summary cards and tab content; filtering results by selected services; export builders (JSON, CSV, HTML, PDF via backend).
- `UtilsModule` — helpers (downloads, formatting, DOM utilities). [Defined in file; used by DataModule for exports.]

Settings:
- Backend URL and refresh interval are editable in the Settings modal. Stored in `localStorage` as `reconToolkitSettings`.

UX Workflow:
1) User inputs target domain and selects recon type/services in `index.html`.
2) `UIModule.handleStartRecon()` collects options and calls `APIModule.startRecon() -> POST /api/recon`.
3) App switches to progress view; `APIModule.startProgressMonitoring()` polls `/api/status/<job_id>`.
4) On completion/cancel/timeout/error, `UIModule.showResults()` renders tabs and content from the backend result using `DataModule.renderResults()`.
5) Optional: user clicks “Enhance with SpiderFoot”; `APIModule.enhanceWithSpiderFoot()` posts to `/api/enhance/<job_id>`; enhancement summary is shown and incorporated into exports.
6) Exports: Dropdown supports JSON/CSV/HTML client-side and PDF server-side via `POST /api/export/pdf`.

Data filtering:
- `DataModule.filterResultsByServices(results, services)` returns a UI-filtered copy so the UI and exports reflect only selected modules (e.g., hide OSINT content when not enabled).

Progress model:
- `UIModule.updateProgress(status)` computes progress as stages advance. It watches `status.status` and times to update the bar and the stage badges.

Accessibility/UX:
- Keyboard support for Enter to start; UI toasts for feedback; responsive design; configurable refresh interval.


## 7. Tooling Matrix: What is used where

- Subdomain enumeration: `Sublist3r` (subprocess), `crt.sh` (HTTP JSON), DNS brute-force
- DNS resolution: `dnspython` (if present) -> `dig` -> `socket`
- WHOIS: `python-whois` (thread w/ timeout) -> `whois` subprocess
- Port scanning: native sockets; optional `nmap` helper provided (not default)
- Tech fingerprint: `builtwith` -> HTTP headers
- OSINT: GitHub Search API (token optional) or HTML scraping; Pastebin scraping
- Cloud exposure: S3 naming heuristics with HTTP GET
- CVEs: `cve.circl.lu`
- Shodan: `shodan` Python package (requires `SHODAN_API_KEY`)
- Typosquatting: `dnstwist`
- SpiderFoot: bundled `backend/spiderfoot`, executed selectively during enhancement

All subprocess usage is wrapped with short timeouts and error handling to keep the pipeline robust and fast.


## 8. Security, Ethics, and Auth

- Use only on assets you own or are explicitly authorized to test.
- Secrets live in `backend/.env` and are not committed.
- `require_authorization()` currently returns `True` (auth not enforced). If you want a simple shared key, extend this function to validate `RECON_ALLOWED_KEY` from headers or params.
- Be aware that invoking external tools can send requests outward; ensure compliance with policy and rate limits.


## 9. Operations and Troubleshooting

Common issues and remedies:
- Backend shows `requests: false` or `whois: false` in `/api/health`:
  - Install missing Python modules via `pip install -r requirements.txt`.
- Subprocess tool unavailable in `/api/tools/test`:
  - Install the tool and add it to PATH (e.g., `dnstwist`, `theHarvester`, `nmap`, `amass`, `gobuster`, `openssl`). The app still functions using alternative sources where available.
- Timeouts or empty results on large targets:
  - Use `normal` or `deep` recon types; ensure internet connectivity; increase timeouts by adjusting `SCAN_TIMEOUTS` in `backend/app.py` if needed.
- BuiltWith blocked/rate-limited:
  - The backend falls back to header-based detection; consider API credentials for more accuracy if you integrate them.
- Shodan errors:
  - Verify `SHODAN_API_KEY` in `backend/.env` and network connectivity.
- GitHub API limits:
  - Set `GITHUB_TOKEN` to increase rate limits, or rely on fallback HTML search.
- PDF export fails (503):
  - Ensure `reportlab` is installed and `render_report_pdf` is importable; verify backend logs.
- Outputs directory confusion:
  - The backend uses `./outputs/` relative to the server’s working directory. If you run the server from the project root, files appear under root `outputs/`.

Logs:
- The backend prints progress, fallbacks used, and exceptions to stdout/stderr; run with `debug=True` (default in `app.run`) to see tracebacks.


## 10. Extensibility

- Add a new enumeration source:
  - Implement a function similar to `crt_sh_subdomains()` and add it to the future set in the subdomain stage of `run_recon()`.
- Add or modify recon types:
  - Update `get_scan_config()` to tune threads, limits, and feature toggles.
- Extend CVE sources or risk scoring:
  - Add new APIs under `cve_search()` or enrich `parse_shodan_cves()`; update enhancement risk weights as needed.
- Enforce authorization:
  - Modify `require_authorization(request)` to validate a header (e.g., `X-Auth-Key`) against `RECON_ALLOWED_KEY`.
- Add new endpoints:
  - Follow existing patterns: input validation, bounded timeouts, and robust error handling; wire into `frontend/script.js` APIModule if UI is needed.


## 11. Reference: Key Functions and Files

Files:
- Backend
  - `backend/app.py` — main server, scan pipeline, endpoints
  - `backend/pdf_export.py` — PDF rendering (KPI, subdomains, hosts, OSINT, SpiderFoot addendum)
  - `backend/spiderfoot/` — SpiderFoot core
  - `backend/theHarvester/` — theHarvester project
- Frontend
  - `frontend/index.html` — UI layout and modals
  - `frontend/script.js` — `APIModule`, `UIModule`, `DataModule`, `UtilsModule`
  - `frontend/style.css` — Theme/styles

Notable backend functions with fallbacks:
- `safe_import()`, `dns_resolve()`, `whois_lookup()`
- `crt_sh_subdomains()`, `dns_bruteforce()`, `run_sublist3r_subprocess()`
- `simple_port_scan()`, `detect_techstack_from_url()`
- `github_search_code()`, `pastebin_search()`, `try_s3_bucket_guess()`
- `cve_search()`, `shodan_lookup_ip()`, `parse_shodan_cves()`
- `get_mx_records()`, `get_typosquats_subprocess()`
- `map_services_to_sf_modules()`, `run_spiderfoot_with_injection()`
- `save_output()` (JSON + CSV snapshots)


## 12. API Examples (cURL)

Start a normal recon:
```bash
curl -X POST http://localhost:5000/api/recon \
  -H "Content-Type: application/json" \
  -d '{
    "target": "example.com",
    "reconType": "normal",
    "services": {
      "domainSubdomain": true,
      "techFingerprint": true,
      "portScan": true,
      "employeeData": true,
      "cloudExposure": false,
      "cveMapping": true
    },
    "useSpiderfoot": false
  }'
```

Poll job status:
```bash
curl http://localhost:5000/api/status/<job_id>
```

Enhance with SpiderFoot:
```bash
curl -X POST http://localhost:5000/api/enhance/<job_id> \
  -H "Content-Type: application/json" \
  -d '{ "services": {"domainSubdomain": true, "employeeData": true} }'
```

Export PDF:
```bash
curl -X POST http://localhost:5000/api/export/pdf \
  -H "Content-Type: application/json" \
  -d @payload.json --output report.pdf
```


## 13. Glossary

- OSINT — Open Source Intelligence
- CVE — Common Vulnerabilities and Exposures
- DNS — Domain Name System
- MX — Mail Exchange (DNS record for email)
- PATH — System executable search path


## 14. Legal Notice

Only use this toolkit for reconnaissance and OSINT on assets you own or for which you have explicit permission. Unauthorized scanning can violate laws and terms of service.
