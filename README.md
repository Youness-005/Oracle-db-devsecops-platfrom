# Oracle SQL DevSecOps PoC

A lightweight Proof-of-Concept web application for **Database DevSecOps: Automated Security Validation of Oracle SQL Migrations**.

It validates Oracle SQL migration scripts through a pipeline:

`Git/SQL Input -> SQL Static Analysis -> Security Policy Engine -> Exception/RBAC Gate -> Oracle Test Sandbox -> Validation Report & KPI Metrics`

## What this PoC includes

- **FastAPI backend** with REST APIs and a server-rendered single-page dashboard.
- **Single-page dashboard UI** (HTML + Tailwind CSS CDN + vanilla JS, no Node/npm build) with a sidebar layout:
  - Pipeline Scanner
  - Security Rules
  - Exceptions & RBAC
  - Scan History & Reports
- **SQL static analyzer** (`sqlparse` + rule patterns) that:
  - strips SQL comments (`-- ...` and `/* ... */`) before matching to reduce false positives,
  - splits statements,
  - reports line numbers, rule IDs, severity, and remediation advice.
- **Configurable policy engine** backed by `config/rules.yaml`.
- **RBAC exception workflow** (Developer submits, Security / DBA Manager approves/rejects).
- **Remediation notification flow**: when a scan is **BLOCKED**, a 5-second remediation popup appears; click to view remediation details, or it is moved to the Remediation inbox in the sidebar.
- **Oracle sandbox execution** using `python-oracledb` in thin mode:
  - reads credentials from environment variables only (no hardcoded secrets),
  - executes approved migrations in a sandbox context,
  - falls back to `SIMULATED_SANDBOX` when Oracle is unavailable (standalone mode).
- **SQLite audit store** (`data/devsecops.db`) for scans, audit logs, and exception requests.
- **Scan history tracking** including executor role (Developer / Security / DBA Manager) and approval info.
- **CI gate script** (`scripts/ci_check.py`) and sample `.gitlab-ci.yml`.
- **Pytest** tests for the core validation and exception workflow.

## Project structure

```text
app/
  main.py            # FastAPI app, API endpoints, UI rendering, demo seeding
  analyzer.py        # SQL comment stripping, parsing/splitting, rule matching
  policy_engine.py   # Loads rules.yaml, evaluates verdicts, rule management
  oracle_sandbox.py  # Oracle thin-mode sandbox execution + simulated fallback
  database.py        # SQLite schema/storage, audit logs, KPIs
config/
  rules.yaml         # Security rules (SEC-001..SEC-005)
templates/
  index.html         # Single-page dashboard (4 tabs)
scripts/
  ci_check.py        # CI pipeline gate (POST /api/validate, exit 0/1)
tests/
  test_validation.py # Pytest suite
.gitlab-ci.yml       # Sample GitLab CI job
docker-compose.yml   # Optional Oracle Database Free sandbox service
.env.example         # Environment variable template
README.md
```

## Security rules (default)

| Rule | Action | Severity | Detects |
|---|---|---|---|
| SEC-001 | BLOCK | CRITICAL | Excessive privileges (`GRANT DBA`, `GRANT ALL PRIVILEGES`, `WITH ADMIN OPTION`, `GRANT ... TO PUBLIC`) |
| SEC-002 | BLOCK | CRITICAL | Destructive ops (`DROP TABLE`, `DROP USER`, `TRUNCATE TABLE`, `DELETE FROM` without `WHERE`) |
| SEC-003 | BLOCK | CRITICAL | Hardcoded credentials (`IDENTIFIED BY "..."` / literal password) |
| SEC-004 | FLAG | HIGH | High-impact changes (`ALTER SYSTEM`, `ALTER DATABASE`, `CREATE USER`, `ALTER USER`) |
| SEC-005 | FLAG | MEDIUM | Risky table alterations (`DROP COLUMN`, `MODIFY(...)`) |

Rules can be toggled active/inactive and extended from the UI (persisted to `config/rules.yaml`).

## Setup & run (local)

### 1. Create/activate a virtual environment and install dependencies

```bash
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

> If you already have a project venv, you can use it directly.

### 2. Configure environment (optional for Oracle sandbox)

```bash
cp .env.example .env
# Edit .env with your Oracle sandbox credentials (or leave as-is to use SIMULATED_SANDBOX)
```

The app reads Oracle settings from environment variables:
`ORACLE_HOST`, `ORACLE_PORT`, `ORACLE_SERVICE`, `ORACLE_USER`, `ORACLE_PASSWORD`, `ORACLE_SANDBOX_SCHEMA`.

**No passwords are hardcoded in code.** If Oracle is unreachable or credentials are missing, the app automatically uses `SIMULATED_SANDBOX` mode so the PoC works standalone.

### 3. Start the web app

```bash
uvicorn app.main:app --reload
```

Open: [http://localhost:8000](http://localhost:8000)

On first startup the app creates `data/devsecops.db` and pre-seeds 6 demo scans (including a comment-only edge case) so the KPI dashboard shows realistic data immediately. Use the **Reset Demo Data** button to restore the demo state.

## Dashboard tabs

1. **Pipeline & SQL Scanner**
   - Visual pipeline stepper with live status.
   - SQL editor + `.sql` upload + 6 pre-loaded scenarios.
   - Line-by-line findings (line, rule, severity, remediation, snippet).
   - Oracle sandbox execution output.
   - Download JSON/HTML validation report.

2. **Security Rules Manager**
   - View rules from `config/rules.yaml`.
   - Toggle rules active/inactive.
   - Add custom regex-based rules.

3. **Exceptions & RBAC Gate**
   - Role switcher: `Developer` / `Security / DBA Manager`.
   - Developer submits exception request for `FLAGGED`/`BLOCKED` scans with justification.
   - Security / DBA Manager approves (re-runs sandbox, marks `APPROVED_WITH_EXCEPTION`) or rejects.

4. **Audit Trail & KPI Metrics**
   - KPI cards: total scans, critical catch rate, false positive rate, avg latency, blocked vs approved.
   - Before-vs-after comparison (manual DBA review ~45 min vs automated <1 sec).
   - Searchable audit log and scan history with report downloads.

## Pre-loaded test scenarios

1. **S1 (Compliant):** Create table + index (approved).
2. **S2 (Compliant):** Safe `ALTER TABLE ADD` column (approved).
3. **S3 (Non-compliant):** `GRANT DBA` / `ALL PRIVILEGES` / hardcoded password (blocked).
4. **S4 (Non-compliant):** `DROP TABLE`, `TRUNCATE`, `DELETE` without `WHERE` (blocked).
5. **S5 (Flagged):** `MODIFY` column + `DROP COLUMN` (flagged, exception workflow demo).
6. **S6 (Edge case):** Dangerous keywords only inside SQL comments (approved; demonstrates low false positives).

## CI / pipeline gate

Run the API, then validate a SQL file:

```bash
python scripts/ci_check.py path/to/migration.sql --api http://localhost:8000
```

Exit codes:
- `0` = `APPROVED` / `APPROVED_WITH_EXCEPTION`
- `1` = `BLOCKED` / `FLAGGED` (without approved exception) or error

A sample GitLab CI job is provided in `.gitlab-ci.yml` (runs on merge requests and validates `migrations/*.sql`).

## Oracle sandbox (optional)

Start Oracle Database Free locally with Docker Compose:

```bash
cp .env.example .env
# set ORACLE_PASSWORD in .env
docker compose up -d oracle-free
```

Then run the app with the same `.env` values exported in your shell (or via your process manager). The sandbox executes approved SQL statements and rolls back where possible. DDL statements may auto-commit in Oracle; use an isolated sandbox schema/database.

If Oracle is not running, the app reports `SIMULATED_SANDBOX` and the UI/CI flow still works.

## API (key endpoints)

- `POST /api/validate` - validate SQL (`{sql, filename, source, role}`)
- `POST /api/validate/upload` - validate uploaded `.sql` file
- `GET /api/scenarios` - list demo scenarios
- `GET /api/rules` / `POST /api/rules` / `PATCH /api/rules/{rule_id}` - manage rules
- `GET /api/exceptions` / `POST /api/exceptions` - exception workflow
- `POST /api/exceptions/{id}/approve` / `POST /api/exceptions/{id}/reject` - manager decision (approve re-runs sandbox)
- `GET /api/scans` / `GET /api/scans/{id}` / `GET /api/scans/{id}/report?format=json|html` - scans & reports
- `GET /api/audit` - audit log
- `GET /api/kpis` - KPI metrics
- `POST /api/demo/reset` - reset and reseed demo data

## Tests

Run the pytest suite:

```bash
pytest -q
```

The tests cover:
- compliant SQL approval,
- `GRANT DBA` blocking,
- `DROP TABLE` blocking,
- comment-only dangerous SQL (false-positive guard),
- exception approval workflow (flagged -> request -> approve -> sandbox re-run -> `APPROVED_WITH_EXCEPTION`).

## Notes / PoC limitations

- This is a PoC, not a production security gate.
- Regex/static checks are configurable but not a full Oracle SQL parser/security engine.
- Oracle sandbox execution is best-effort and should run against an isolated non-production database.
- For production, integrate with real IAM/SSO, secret managers, change management, and immutable audit storage.
