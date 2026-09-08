# Phishing Detection Application

A Python application that analyzes email messages for phishing indicators
using local heuristic checks, optional external threat-intelligence API
integrations, and a database-backed scan history. Ships with a CLI, a
REST API, a test suite, and container definitions for local or
docker-compose deployment.

## How it works

1. **Parse** — `phishing_detector/email_parser.py` parses a raw RFC 5322
   email (`.eml`) into headers, text/HTML bodies, and attachments.
2. **Check** — `phishing_detector/checks/` runs independent heuristics:
   - `header_checks.py` — Reply-To/Return-Path spoofing, SPF/DKIM/DMARC
     failures, display-name impersonation, missing Received headers.
   - `content_checks.py` — urgency/pressure language, credential-harvesting
     phrases, generic greetings, alarming subject formatting.
   - `link_checks.py` — IP-literal URLs, URL shorteners, punycode domains,
     anchor-text/href mismatches.
   - `attachment_checks.py` — dangerous/executable extensions, double
     extensions, macro-enabled Office documents.
3. **Enrich (optional)** — `phishing_detector/integrations/` looks up
   extracted URLs against VirusTotal and Google Safe Browsing when API
   keys are configured. Lookups fail open: a missing key or a network
   error is logged and skipped rather than blocking the scan.
4. **Score** — `phishing_detector/scoring.py` combines findings into a
   0-100 risk score (with diminishing returns per additional finding) and
   a `LOW` / `MEDIUM` / `HIGH` / `CRITICAL` verdict.
5. **Persist** — `phishing_detector/scanner.py` stores each scan and its
   findings via SQLAlchemy (`phishing_detector/models.py`), so history can
   be browsed later through the CLI or API.

## Requirements

- Python 3.11+
- Docker + Docker Compose (for containerized deployment)

## Local setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
pip install -e .
cp .env.example .env   # optional: configure API keys / thresholds
```

## CLI usage

```bash
# Scan a raw email file
python -m phishing_detector scan path/to/message.eml
python -m phishing_detector scan path/to/message.eml --json

# Browse scan history
python -m phishing_detector list
python -m phishing_detector show <scan_id>
```

The `scan` command exits with status `1` when the verdict is `HIGH` or
`CRITICAL`, so it can be wired into a mail-pipeline or CI check.

## REST API

```bash
uvicorn phishing_detector.api:app --reload
```

- `POST /scans` — `{"raw_email": "..."}` → scan result
- `POST /scans/upload` — multipart file upload of a `.eml` → scan result
- `GET /scans` — recent scan summaries
- `GET /scans/{id}` — full scan detail, including findings
- `GET /health` — liveness check

Interactive docs are served at `/docs` (Swagger UI) once the API is running.

## Configuration

All configuration is environment-driven (see `.env.example`):

| Variable | Purpose |
|---|---|
| `PHISHING_DB_URL` | SQLAlchemy database URL (defaults to local SQLite) |
| `LOG_LEVEL`, `LOG_FILE` | Logging verbosity and rotating log file path |
| `ENABLE_EXTERNAL_LOOKUPS` | Set `false` to run fully offline |
| `VIRUSTOTAL_API_KEY`, `SAFE_BROWSING_API_KEY` | Optional threat-intel API keys |
| `THRESHOLD_MEDIUM`, `THRESHOLD_HIGH`, `THRESHOLD_CRITICAL` | Score-to-verdict thresholds |

## Testing

```bash
pip install -r requirements-dev.txt
pytest
```

The suite covers email parsing, each heuristic check, scoring behavior,
end-to-end scanning against sample benign/phishing fixtures
(`tests/fixtures/`), external API clients (mocked with `responses`), the
CLI, and the REST API. External API tests never make real network calls.

## Running with Docker

```bash
docker compose up --build
```

This starts the API (port `8000`) backed by a Postgres database. Set
`VIRUSTOTAL_API_KEY` / `SAFE_BROWSING_API_KEY` in a `.env` file at the repo
root to enable external lookups inside the container; the app runs fine
without them, using local heuristics only.

To build/run just the application image against SQLite instead:

```bash
docker build -f docker/Dockerfile -t phishing-detector .
docker run -p 8000:8000 -v phishing_data:/app/data \
  -e PHISHING_DB_URL=sqlite:////app/data/phishing_detector.db \
  phishing-detector
```

## Project layout

```
phishing_detector/
  checks/            heuristic checks (headers, content, links, attachments)
  integrations/       external threat-intel API clients
  email_parser.py     raw email -> structured ParsedEmail
  scoring.py           findings -> risk score / verdict
  scanner.py            orchestration + persistence
  models.py, database.py   SQLAlchemy models and session management
  cli.py, api.py        command-line and REST entry points
tests/                 pytest suite + sample .eml fixtures
docker/Dockerfile, docker-compose.yml   containerization
```
