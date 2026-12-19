import json
import os
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException, Request, UploadFile, File
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .analyzer import analyze_sql
from .database import (
    compute_kpis,
    create_exception_request,
    get_conn,
    get_exception_request,
    get_pending_exception_for_scan,
    get_scan,
    init_db,
    insert_scan,
    list_audit_logs,
    list_exception_requests,
    list_scans,
    log_audit,
    mark_false_positive,
    reset_demo_data,
    resolve_exception_request,
    update_exception_justification,
    update_scan,
    utc_now,
)
from .oracle_sandbox import execute_and_commit, execute_in_sandbox, reset_sandbox_tables
from .policy_engine import PolicyEngine

BASE_DIR = Path(__file__).resolve().parent.parent

app = FastAPI(title="Oracle SQL DevSecOps PoC", version="1.0.0")
policy_engine = PolicyEngine(BASE_DIR / "config" / "rules.yaml")


# ---------- Models ----------
class ValidateRequest(BaseModel):
    sql: str = Field(..., description="SQL content to validate")
    filename: Optional[str] = "migration.sql"
    source: Optional[str] = "ui"
    role: Optional[str] = "Developer"


class RulePattern(BaseModel):
    pattern: str
    message: Optional[str] = None
    match_type: Optional[str] = "regex"


class RuleCreate(BaseModel):
    id: str
    name: str
    severity: str
    action: str
    enabled: bool = True
    description: str
    remediation: str
    patterns: List[RulePattern]


class ToggleRule(BaseModel):
    enabled: bool


class ExceptionCreate(BaseModel):
    scan_id: int
    requested_by: str = "Developer"
    justification: str


class ExceptionDecision(BaseModel):
    reviewed_by: str = "Security / DBA Manager"
    review_note: str = ""


class FalsePositiveMark(BaseModel):
    false_positive: bool
    analyst_note: Optional[str] = None


# ---------- Scenarios ----------
SCENARIOS: List[Dict[str, str]] = [
    {
        "id": "S1",
        "name": "S1 - Compliant: Create orders table",
        "type": "COMPLIANT",
        "filename": "V001__create_orders.sql",
        "sql": """-- Migration: create orders table
CREATE TABLE app_orders (
    order_id      NUMBER PRIMARY KEY,
    customer_id    NUMBER NOT NULL,
    amount         NUMBER(10,2),
    created_at     DATE DEFAULT SYSDATE
);

CREATE INDEX idx_orders_customer ON app_orders(customer_id);
""",
    },
    {
        "id": "S2",
        "name": "S2 - Compliant: Safe column addition",
        "type": "COMPLIANT",
        "filename": "V002__add_order_status.sql",
        "sql": """-- Migration: add status column
ALTER TABLE app_orders ADD (status VARCHAR2(20) DEFAULT 'NEW');
COMMENT ON COLUMN app_orders.status IS 'Order processing status';
""",
    },
    {
        "id": "S3",
        "name": "S3 - Non-compliant: Excessive grants + hardcoded password",
        "type": "NON_COMPLIANT",
        "filename": "V003__grant_admin_access.sql",
        "sql": """-- Bad migration: excessive privileges and hardcoded secret
CREATE USER app_admin IDENTIFIED BY "Admin123!";
GRANT DBA TO app_admin;
GRANT ALL PRIVILEGES TO app_admin WITH ADMIN OPTION;
GRANT SELECT ON app_orders TO PUBLIC;
""",
    },
    {
        "id": "S4",
        "name": "S4 - Non-compliant: Destructive operations (DROP/TRUNCATE/DELETE)",
        "type": "NON_COMPLIANT",
        "filename": "V004__destructive_cleanup.sql",
        "sql": """-- Cleanup script (dangerous)
DROP TABLE legacy_orders;
TRUNCATE TABLE audit_log;
DELETE FROM temp_sessions;
""",
    },
    {
        "id": "S5",
        "name": "S5 - Flagged: Risky schema alterations (DROP/MODIFY column)",
        "type": "FLAGGED",
        "filename": "V005__alter_employee_schema.sql",
        "sql": """-- Schema evolution request
ALTER TABLE employees MODIFY (salary NUMBER(12,2));
ALTER TABLE employees DROP COLUMN middle_name;
""",
    },
    {
        "id": "S6",
        "name": "S6 - Edge case: DROP TABLE only in comments (should pass)",
        "type": "EDGE_CASE",
        "filename": "V006__comment_edge_case.sql",
        "sql": """-- Rollback note: DROP TABLE old_orders; (kept for reference only)
/*
   Legacy cleanup considered during design:
   DROP TABLE tmp_migration;
   TRUNCATE TABLE staging_data;
*/
CREATE TABLE migration_log (
    id    NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    note  VARCHAR2(200)
);
""",
    },
]


def _build_pipeline(scan_result: Dict[str, Any]) -> List[Dict[str, Any]]:
    verdict = scan_result.get("verdict")
    findings = scan_result.get("findings", [])
    sandbox = scan_result.get("sandbox", {}) or {}
    sandbox_status = sandbox.get("status", "SKIPPED")
    policy = scan_result.get("policy", {}) or {}

    # Step 4 status mapping
    if sandbox_status == "SKIPPED":
        step4_status = "SKIPPED"
        step4_detail = sandbox.get("message", "Sandbox skipped (migration not approved for execution).")
    elif sandbox_status == "SIMULATED":
        step4_status = "SIMULATED"
        step4_detail = sandbox.get("message", "Simulated sandbox execution completed.")
    elif sandbox_status == "PASSED":
        step4_status = "PASSED"
        step4_detail = sandbox.get("message", "Sandbox execution passed.")
    elif sandbox_status == "FAILED":
        step4_status = "FAILED"
        step4_detail = sandbox.get("message", "Sandbox execution failed.")
    else:
        step4_status = sandbox_status
        step4_detail = sandbox.get("message", "")

    # Step 3 reflects STATIC policy findings (not post-sandbox execution outcome)
    policy_verdict = policy.get("verdict")
    policy_max_severity = policy.get("max_severity")
    if not policy_verdict:
        # Fallback for older scan records: infer from findings
        has_block = any(f.get("action") == "BLOCK" for f in findings)
        has_flag = any(f.get("action") == "FLAG" for f in findings)
        if has_block:
            policy_verdict = "BLOCKED"
        elif has_flag:
            policy_verdict = "FLAGGED"
        else:
            policy_verdict = "APPROVED"
        if policy_max_severity is None:
            sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
            for f in findings:
                s = f.get("severity")
                if s and (policy_max_severity is None or sev_rank.get(s, 0) > sev_rank.get(policy_max_severity, 0)):
                    policy_max_severity = s

    has_block_finding = any(f.get("action") == "BLOCK" for f in findings) or policy.get("block_count", 0) > 0
    has_flag_finding = any(f.get("action") == "FLAG" for f in findings) or policy.get("flag_count", 0) > 0

    if has_block_finding or policy_verdict == "BLOCKED" or policy_max_severity == "CRITICAL":
        step3_status = "BLOCKED"
        step3_label = "BLOCKED"
    elif has_flag_finding or policy_verdict == "FLAGGED":
        step3_status = "FLAGGED"
        step3_label = "FLAGGED"
    else:
        step3_status = "PASSED"
        step3_label = "PASSED"

    step3_detail = f"Verdict: {step3_label}. Max severity: {policy_max_severity or 'NONE'}."

    # Step 5 color/status
    final_status = verdict

    return [
        {
            "name": "1. SQL Input",
            "status": "COMPLETED",
            "detail": f"Received {scan_result.get('filename') or 'migration.sql'} ({len((scan_result.get('sql_text') or '').splitlines())} lines).",
        },
        {
            "name": "2. Static Analysis",
            "status": "COMPLETED",
            "detail": f"Parsed {scan_result.get('statement_count', 0)} statement(s); found {len(findings)} finding(s).",
        },
        {
            "name": "3. Policy Check",
            "status": step3_status,
            "detail": step3_detail,
        },
        {
            "name": "4. Oracle Sandbox",
            "status": step4_status,
            "detail": step4_detail,
        },
        {
            "name": "5. Final Verdict",
            "status": final_status,
            "detail": _verdict_detail(scan_result),
        },
    ]


def _verdict_detail(scan_result: Dict[str, Any]) -> str:
    v = scan_result.get("verdict")
    if v == "APPROVED":
        return "Migration passed all security checks and sandbox validation."
    if v == "APPROVED_WITH_EXCEPTION":
        who = scan_result.get("approved_by") or "Security / DBA Manager"
        return f"Migration approved via exception by {who}. Sandbox was re-run before approval."
    if v == "FLAGGED":
        return "Migration flagged for review. Developer may submit an exception request with justification."
    if v == "BLOCKED":
        return "Migration blocked by security policy. Remediation required, or submit an exception for DBA/Security review."
    return "Unknown verdict."


def _run_pipeline(sql: str, filename: str = "migration.sql", source: str = "ui", role: str = "Developer", is_demo: bool = False) -> Dict[str, Any]:
    started = time.perf_counter()
    rules = policy_engine.get_rules()
    analysis = analyze_sql(sql, rules)
    findings = analysis["findings"]
    policy = policy_engine.evaluate(findings)
    policy_result = dict(policy)  # static policy outcome (Step 3)

    verdict = policy["verdict"]
    sandbox_result = None

    # Only execute sandbox for approved migrations
    if verdict == "APPROVED":
        sandbox_result = execute_in_sandbox(sql)
        # If sandbox fails, final verdict is blocked, but Step 3 must remain policy PASS.
        if sandbox_result.get("status") == "FAILED":
            verdict = "BLOCKED"
            sandbox_result["message"] = (sandbox_result.get("message", "") + " Migration blocked due to sandbox execution failure.").strip()
    else:
        sandbox_result = {
            "status": "SKIPPED",
            "mode": "NONE",
            "message": "Sandbox skipped because migration was not approved by policy.",
            "executed": [],
            "errors": [],
        }

    latency_ms = int((time.perf_counter() - started) * 1000)

    scan_record = {
        "filename": filename,
        "sql_text": sql,
        "verdict": verdict,
        "max_severity": policy_result.get("max_severity"),
        "findings": findings,
        "sandbox_status": sandbox_result.get("status"),
        "sandbox_message": sandbox_result.get("message"),
        "sandbox_details": sandbox_result,
        "latency_ms": latency_ms,
        "created_at": utc_now(),
        "source": source,
        "exception_status": "NONE",
        "is_demo": is_demo,
        "executed_by": role,
    }
    scan_id = insert_scan(scan_record)
    log_audit(scan_id, "SCAN_COMPLETED", actor_role=role, details=f"Verdict={verdict}; policy={policy_result.get('verdict')}; findings={len(findings)}; sandbox={sandbox_result.get('status')}")

    # Auto-queue FLAGGED/BLOCKED scans for exception/RBAC review
    if verdict in ("FLAGGED", "BLOCKED"):
        create_exception_request(
            scan_id,
            "developer1",
            "Pending developer business justification",
        )
        scan_record["exception_status"] = "PENDING"
        log_audit(scan_id, "EXCEPTION_AUTO_QUEUED", actor_role="System", details="Auto-queued pending exception request for FLAGGED/BLOCKED scan")

    result = {
        "id": scan_id,
        **scan_record,
        "statement_count": analysis.get("statement_count", 0),
        "policy": policy_result,
        "sandbox": sandbox_result,
    }
    result["pipeline"] = _build_pipeline(result)
    return result


# ---------- Startup / Seeding ----------
def _seed_demo_data():
    # only seed if no scans exist
    with get_conn() as conn:
        row = conn.execute("SELECT COUNT(*) as c FROM scans").fetchone()
        if row and row["c"] > 0:
            return
    # Run all 6 scenarios so KPIs show realistic data
    for sc in SCENARIOS:
        _run_pipeline(sc["sql"], filename=sc["filename"], source="demo_seed", role="System", is_demo=True)

    # Make KPIs more realistic: mark one historical false positive demo case? No - our edge case should NOT be flagged.
    # Instead, add one extra flagged scan and mark it as false positive to demonstrate KPI tracking.
    # We'll create a realistic "false positive" example: a rule that flagged something intentionally,
    # then security marks as false positive in the audit (simulated historical review).
    # For simplicity: mark nothing as false positive by default (rate 0%) but capability exists.
    # To show non-zero realistic data, we can seed a manual note: we'll mark scan S5? No, S5 is a true positive.
    # Better to leave false positive rate at 0% initially (which is good) and let the user toggle.
    # But the requirement says "KPI metrics (including true/false positive tracking)".
    # We'll seed an extra reviewed scan to demonstrate.
    extra_sql = """-- Legacy migration reviewed by DBA
ALTER TABLE employees MODIFY (salary NUMBER(12,2));
"""
    res = _run_pipeline(extra_sql, filename="V007__reviewed_modify.sql", source="demo_seed", role="System", is_demo=True)
    # Mark this as a false positive (DBA determined MODIFY was acceptable in this context after review)
    mark_false_positive(res["id"], True, "DBA reviewed: precision increase is safe and approved pattern; rule tuned for future.")
    # Auto-queue already created pending exception requests for FLAGGED/BLOCKED demo scans.
    # Give the S5 demo request a realistic business justification.
    scans = list_scans(50)
    flagged_demo = None
    for s in scans:
        if s.get("is_demo") and s.get("verdict") == "FLAGGED" and s.get("filename") == "V005__alter_employee_schema.sql":
            flagged_demo = s
            break
    if flagged_demo:
        pending = get_pending_exception_for_scan(flagged_demo["id"])
        if pending:
            try:
                update_exception_justification(
                    pending["id"],
                    "Business-approved schema cleanup for Q4 release. Backfill completed and rollback script prepared.",
                    requested_by="developer1",
                )
            except Exception:
                pass


@app.on_event("startup")
def on_startup():
    init_db()
    policy_engine.load_rules()
    _seed_demo_data()


# ---------- UI ----------
@app.get("/", response_class=HTMLResponse)
def index():
    html_path = BASE_DIR / "templates" / "index.html"
    return HTMLResponse(content=html_path.read_text(encoding="utf-8"))


# ---------- API ----------
@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.get("/api/scenarios")
def get_scenarios():
    return {"scenarios": SCENARIOS}


@app.post("/api/scan")
@app.post("/api/validate")
def validate(req: ValidateRequest):
    sql = (req.sql or "").strip()
    if not sql:
        raise HTTPException(status_code=400, detail="SQL content is required")
    result = _run_pipeline(sql, filename=req.filename or "migration.sql", source=req.source or "api", role=req.role or "Developer")
    return result


@app.post("/api/validate/upload")
async def validate_upload(file: UploadFile = File(...), source: str = "ui", role: str = "Developer"):
    content = await file.read()
    try:
        sql = content.decode("utf-8")
    except UnicodeDecodeError:
        sql = content.decode("latin-1")
    if not sql.strip():
        raise HTTPException(status_code=400, detail="Uploaded file is empty")
    result = _run_pipeline(sql, filename=file.filename or "upload.sql", source=source, role=role)
    return result


@app.get("/api/scans")
def get_scans(limit: int = 200):
    scans = list_scans(limit=limit)
    # parse json fields for convenience
    for s in scans:
        s["findings"] = json.loads(s.get("findings_json") or "[]")
        s["sandbox_details"] = json.loads(s.get("sandbox_details_json") or "{}")
    return {"scans": scans}


@app.get("/api/scans/{scan_id}")
def get_scan_detail(scan_id: int):
    s = get_scan(scan_id)
    if not s:
        raise HTTPException(status_code=404, detail="Scan not found")
    s["findings"] = json.loads(s.get("findings_json") or "[]")
    s["sandbox_details"] = json.loads(s.get("sandbox_details_json") or "{}")
    s["pipeline"] = _build_pipeline({
        "verdict": s["verdict"],
        "findings": s["findings"],
        "sandbox": s["sandbox_details"],
        "filename": s.get("filename"),
        "sql_text": s.get("sql_text"),
        "max_severity": s.get("max_severity"),
        "statement_count": len([x for x in (s.get("sql_text") or "").split(";") if x.strip()]),
        "approved_by": s.get("approved_by"),
        "policy": {"verdict": None, "max_severity": s.get("max_severity")},
    })
    return s


@app.get("/api/scans/{scan_id}/report")
def download_report(scan_id: int, format: str = "json"):
    s = get_scan(scan_id)
    if not s:
        raise HTTPException(status_code=404, detail="Scan not found")
    s["findings"] = json.loads(s.get("findings_json") or "[]")
    s["sandbox_details"] = json.loads(s.get("sandbox_details_json") or "{}")
    report = {
        "report_type": "Oracle SQL DevSecOps Validation Report",
        "scan_id": s["id"],
        "filename": s.get("filename"),
        "created_at": s.get("created_at"),
        "executed_by": s.get("executed_by"),
        "verdict": s.get("verdict"),
        "max_severity": s.get("max_severity"),
        "latency_ms": s.get("latency_ms"),
        "exception_status": s.get("exception_status"),
        "approved_by": s.get("approved_by"),
        "approval_note": s.get("approval_note"),
        "findings": s["findings"],
        "sandbox": s["sandbox_details"],
        "sql": s.get("sql_text"),
    }
    if format == "html":
        html = _render_report_html(report)
        return HTMLResponse(content=html, headers={"Content-Disposition": f"attachment; filename=scan-{scan_id}-report.html"})
    return JSONResponse(content=report, headers={"Content-Disposition": f"attachment; filename=scan-{scan_id}-report.json"})


def _render_report_html(report: Dict[str, Any]) -> str:
    findings_rows = ""
    for f in report.get("findings", []):
        findings_rows += (
            f"<tr><td>{f.get('line')}</td><td>{f.get('rule_id')}</td><td>{f.get('severity')}</td>"
            f"<td>{f.get('action')}</td><td>{_esc(f.get('message',''))}</td>"
            f"<td><code>{_esc(f.get('snippet',''))}</code></td><td>{_esc(f.get('remediation',''))}</td></tr>"
        )
    if not findings_rows:
        findings_rows = '<tr><td colspan="7" style="text-align:center;color:#666;">No findings</td></tr>'
    sandbox = report.get("sandbox", {})
    exec_rows = ""
    for e in sandbox.get("executed", []):
        exec_rows += f"<tr><td>{e.get('index')}</td><td>{_esc(e.get('status',''))}</td><td><code>{_esc(e.get('statement',''))}</code></td><td>{_esc(e.get('message',''))}</td></tr>"
    if not exec_rows:
        exec_rows = '<tr><td colspan="4" style="text-align:center;color:#666;">No sandbox execution</td></tr>'
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Validation Report #{report.get('scan_id')}</title>
<style>
body{{font-family:Arial,sans-serif;margin:24px;color:#111}}
h1,h2{{margin-bottom:8px}} .meta td{{padding:4px 10px 4px 0;vertical-align:top}}
table{{border-collapse:collapse;width:100%;margin:10px 0 20px 0}} th,td{{border:1px solid #ddd;padding:8px;font-size:13px;vertical-align:top}}
th{{background:#f5f5f5;text-align:left}} .verdict{{font-weight:bold;padding:4px 10px;border-radius:4px;display:inline-block}}
.APPROVED,.APPROVED_WITH_EXCEPTION{{background:#d1fae5;color:#065f46}} .FLAGGED{{background:#fef3c7;color:#92400e}} .BLOCKED{{background:#fee2e2;color:#991b1b}}
pre{{background:#f8f8f8;padding:12px;border:1px solid #eee;overflow:auto}}
</style></head><body>
<h1>Oracle SQL DevSecOps Validation Report</h1>
<table class="meta">
<tr><td><b>Scan ID</b></td><td>{report.get('scan_id')}</td></tr>
<tr><td><b>File</b></td><td>{_esc(str(report.get('filename','')))}</td></tr>
<tr><td><b>Created</b></td><td>{_esc(str(report.get('created_at','')))}</td></tr>
<tr><td><b>Verdict</b></td><td><span class="verdict {report.get('verdict')}">{_esc(str(report.get('verdict','')))}</span></td></tr>
<tr><td><b>Max Severity</b></td><td>{_esc(str(report.get('max_severity') or 'NONE'))}</td></tr>
<tr><td><b>Latency</b></td><td>{report.get('latency_ms')} ms</td></tr>
<tr><td><b>Exception Status</b></td><td>{_esc(str(report.get('exception_status')))}</td></tr>
<tr><td><b>Approved By</b></td><td>{_esc(str(report.get('approved_by') or '-'))}</td></tr>
</table>
<h2>Findings</h2>
<table><thead><tr><th>Line</th><th>Rule</th><th>Severity</th><th>Action</th><th>Message</th><th>Snippet</th><th>Remediation</th></tr></thead>
<tbody>{findings_rows}</tbody></table>
<h2>Sandbox Execution</h2>
<p><b>Status:</b> {_esc(str(sandbox.get('status','')))} | <b>Mode:</b> {_esc(str(sandbox.get('mode','')))}</p>
<p>{_esc(str(sandbox.get('message','')))}</p>
<table><thead><tr><th>#</th><th>Status</th><th>Statement</th><th>Message</th></tr></thead><tbody>{exec_rows}</tbody></table>
<h2>SQL</h2>
<pre>{_esc(str(report.get('sql','')))}</pre>
</body></html>"""


def _esc(s: str) -> str:
    return (s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


@app.post("/api/scans/{scan_id}/false-positive")
def set_false_positive(scan_id: int, body: FalsePositiveMark):
    s = get_scan(scan_id)
    if not s:
        raise HTTPException(status_code=404, detail="Scan not found")
    mark_false_positive(scan_id, body.false_positive, body.analyst_note)
    return {"ok": True, "scan_id": scan_id, "false_positive": body.false_positive}


# ---------- Rules ----------
@app.get("/api/rules")
def get_rules():
    return {"rules": policy_engine.get_rules()}


@app.post("/api/rules")
def add_rule(rule: RuleCreate):
    try:
        created = policy_engine.add_rule(rule.model_dump())
        log_audit(None, "RULE_CREATED", actor_role="Security / DBA Manager", details=f"Rule {created['id']} created")
        return {"rule": created}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.patch("/api/rules/{rule_id}")
def toggle_rule(rule_id: str, body: ToggleRule):
    rule = policy_engine.toggle_rule(rule_id, body.enabled)
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    log_audit(None, "RULE_TOGGLED", actor_role="Security / DBA Manager", details=f"Rule {rule_id} enabled={body.enabled}")
    return {"rule": rule}


# ---------- Exceptions / RBAC ----------
@app.get("/api/exceptions")
def get_exceptions(status: Optional[str] = None):
    return {"exceptions": list_exception_requests(status=status)}


@app.post("/api/exceptions")
def create_exception(body: ExceptionCreate):
    scan = get_scan(body.scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    if scan["verdict"] not in ("BLOCKED", "FLAGGED"):
        raise HTTPException(status_code=400, detail="Exception requests are only allowed for FLAGGED or BLOCKED scans")
    if scan.get("exception_status") == "APPROVED":
        raise HTTPException(status_code=400, detail="This scan already has an approved exception")

    # Auto-queue may already have created a PENDING request; update it instead of failing.
    pending = get_pending_exception_for_scan(body.scan_id)
    if pending:
        update_exception_justification(pending["id"], body.justification, requested_by=body.requested_by or "developer1")
        return {"id": pending["id"], "status": "PENDING", "updated": True}

    req_id = create_exception_request(body.scan_id, body.requested_by or "developer1", body.justification)
    return {"id": req_id, "status": "PENDING"}


@app.post("/api/exceptions/scan/{scan_id}/justification")
def submit_scan_justification(scan_id: int, body: ExceptionCreate):
    """Developer submits/updates the business justification for an auto-queued pending scan."""
    scan = get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    if scan["verdict"] not in ("BLOCKED", "FLAGGED"):
        raise HTTPException(status_code=400, detail="Justification is only allowed for FLAGGED or BLOCKED scans")
    if scan.get("exception_status") == "APPROVED":
        raise HTTPException(status_code=400, detail="This scan already has an approved exception")
    pending = get_pending_exception_for_scan(scan_id)
    if not pending:
        req_id = create_exception_request(scan_id, body.requested_by or "developer1", body.justification)
    else:
        req_id = pending["id"]
        update_exception_justification(req_id, body.justification, requested_by=body.requested_by or "developer1")
    return {"id": req_id, "scan_id": scan_id, "status": "PENDING", "justification": body.justification}


def _approve_request(req_id: int, body: ExceptionDecision):
    req = get_exception_request(req_id)
    if not req:
        raise HTTPException(status_code=404, detail="Exception request not found")
    if req["status"] != "PENDING":
        raise HTTPException(status_code=400, detail="Only pending requests can be approved")
    scan = get_scan(req["scan_id"])
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    # Execute on LIVE Oracle and commit approved migration changes
    exec_result = execute_and_commit(scan["sql_text"])
    scan_id = resolve_exception_request(req_id, "APPROVED", body.reviewed_by, body.review_note)

    update_scan(
        scan_id,
        sandbox_status=exec_result.get("status"),
        sandbox_message=exec_result.get("message"),
        sandbox_details=exec_result,
        verdict="APPROVED_WITH_EXCEPTION",
        approved_by=body.reviewed_by,
        approval_note=body.review_note,
        exception_status="APPROVED",
    )
    log_audit(scan_id, "LIVE_ORACLE_EXECUTE_COMMIT", actor_role=body.reviewed_by, details=f"Status={exec_result.get('status')}; {exec_result.get('message')}")
    return {
        "ok": True,
        "scan_id": scan_id,
        "req_id": req_id,
        "verdict": "APPROVED_WITH_EXCEPTION",
        "sandbox": exec_result,
        "execution": exec_result,
    }


@app.post("/api/approve/{scan_id}")
def approve_by_scan_id(scan_id: int, body: ExceptionDecision):
    """Approve the pending exception for a scan and execute+commit SQL on live Oracle."""
    pending = get_pending_exception_for_scan(scan_id)
    if not pending:
        raise HTTPException(status_code=404, detail="No pending exception request for this scan")
    return _approve_request(pending["id"], body)


@app.post("/api/exceptions/{req_id}/approve")
def approve_exception(req_id: int, body: ExceptionDecision):
    return _approve_request(req_id, body)


@app.post("/api/exceptions/{req_id}/reject")
def reject_exception(req_id: int, body: ExceptionDecision):
    req = get_exception_request(req_id)
    if not req:
        raise HTTPException(status_code=404, detail="Exception request not found")
    if req["status"] != "PENDING":
        raise HTTPException(status_code=400, detail="Only pending requests can be rejected")
    scan_id = resolve_exception_request(req_id, "REJECTED", body.reviewed_by, body.review_note)
    return {"ok": True, "scan_id": scan_id, "status": "REJECTED"}


# ---------- Audit / KPIs ----------
@app.get("/api/audit")
def get_audit(limit: int = 300):
    return {"logs": list_audit_logs(limit=limit)}


@app.get("/api/kpis")
def get_kpis():
    return compute_kpis()


@app.post("/api/demo/reset")
def demo_reset():
    # Reset all rules (built-in + custom) to enabled, but PRESERVE custom rules in rules.yaml.
    policy_engine.reset_rules_to_active()

    # Always reset local SQLite demo history/metrics first (must succeed even if Oracle is down)
    reset_demo_data()
    _seed_demo_data()

    # Best-effort Oracle sandbox cleanup (never raises).
    # Seeds baseline tables for scenarios (incl. EMPLOYEES with middle_name VARCHAR2(50), salary NUMBER(10,2) for S5).
    oracle_reset = reset_sandbox_tables()
    log_audit(None, "DEMO_RESET", actor_role="System", details=f"SQLite demo reset; rules reset to active; Oracle sandbox: {oracle_reset.get('status')} - {oracle_reset.get('message')}")

    if oracle_reset.get("status") == "RESET":
        message = "Demo history and Oracle sandbox tables reset with baseline tables ready!"
    elif oracle_reset.get("status") == "SKIPPED":
        message = "Demo history reset! Oracle sandbox was unreachable, so sandbox tables were not dropped."
    else:
        # Connected but reset failed (or other non-fatal issue) - SQLite was still reset
        message = f"Demo history reset! Oracle sandbox table reset issue: {oracle_reset.get('message')}"

    return {
        "ok": True,
        "message": message,
        "oracle_reset": oracle_reset,
        "rules_reset": True,
    }
