import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = BASE_DIR / "data" / "devsecops.db"


def get_db_path() -> Path:
    env_path = os.environ.get("DEVSECOPS_DB_PATH")
    if env_path:
        return Path(env_path)
    return DEFAULT_DB_PATH


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def get_conn():
    db_path = get_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    with get_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT,
                sql_text TEXT NOT NULL,
                verdict TEXT NOT NULL,
                max_severity TEXT,
                findings_json TEXT NOT NULL,
                sandbox_status TEXT,
                sandbox_message TEXT,
                sandbox_details_json TEXT,
                latency_ms INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                source TEXT DEFAULT 'ui',
                exception_status TEXT DEFAULT 'NONE',
                approved_by TEXT,
                approval_note TEXT,
                is_demo INTEGER DEFAULT 0,
                false_positive INTEGER DEFAULT 0,
                analyst_note TEXT,
                executed_by TEXT
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER,
                action TEXT NOT NULL,
                actor_role TEXT,
                details TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY(scan_id) REFERENCES scans(id)
            );

            CREATE TABLE IF NOT EXISTS exception_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                requested_by TEXT NOT NULL,
                justification TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'PENDING',
                reviewed_by TEXT,
                review_note TEXT,
                created_at TEXT NOT NULL,
                reviewed_at TEXT,
                FOREIGN KEY(scan_id) REFERENCES scans(id)
            );

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            """
        )
        # Lightweight migration for existing DBs
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(scans)").fetchall()}
        if "executed_by" not in cols:
            conn.execute("ALTER TABLE scans ADD COLUMN executed_by TEXT")


def log_audit(scan_id, action, actor_role=None, details=None):
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO audit_logs (scan_id, action, actor_role, details, created_at) VALUES (?, ?, ?, ?, ?)",
            (scan_id, action, actor_role, details, utc_now()),
        )


def insert_scan(record: dict) -> int:
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO scans (
                filename, sql_text, verdict, max_severity, findings_json,
                sandbox_status, sandbox_message, sandbox_details_json,
                latency_ms, created_at, source, exception_status, approved_by, approval_note, is_demo,
                false_positive, analyst_note, executed_by
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.get("filename"),
                record["sql_text"],
                record["verdict"],
                record.get("max_severity"),
                json.dumps(record.get("findings", [])),
                record.get("sandbox_status"),
                record.get("sandbox_message"),
                json.dumps(record.get("sandbox_details", {})),
                record.get("latency_ms", 0),
                record.get("created_at", utc_now()),
                record.get("source", "ui"),
                record.get("exception_status", "NONE"),
                record.get("approved_by"),
                record.get("approval_note"),
                1 if record.get("is_demo") else 0,
                1 if record.get("false_positive") else 0,
                record.get("analyst_note"),
                record.get("executed_by"),
            ),
        )
        return int(cur.lastrowid)


def update_scan(scan_id: int, **fields):
    if not fields:
        return
    keys = []
    values = []
    for k, v in fields.items():
        if k in ("findings", "sandbox_details"):
            k = f"{k}_json" if k == "findings" else "sandbox_details_json"
            v = json.dumps(v)
        keys.append(f"{k} = ?")
        values.append(v)
    values.append(scan_id)
    with get_conn() as conn:
        conn.execute(f"UPDATE scans SET {', '.join(keys)} WHERE id = ?", values)


def get_scan(scan_id: int):
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return dict(row) if row else None


def list_scans(limit: int = 200):
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]


def list_audit_logs(limit: int = 300):
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT a.*, s.filename, s.verdict
            FROM audit_logs a
            LEFT JOIN scans s ON a.scan_id = s.id
            ORDER BY a.id DESC LIMIT ?
            """,
            (limit,),
        )
        return [dict(r) for r in rows]


def create_exception_request(scan_id: int, requested_by: str, justification: str) -> int:
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO exception_requests (scan_id, requested_by, justification, status, created_at)
            VALUES (?, ?, ?, 'PENDING', ?)
            """,
            (scan_id, requested_by, justification, utc_now()),
        )
        req_id = int(cur.lastrowid)
        conn.execute("UPDATE scans SET exception_status = 'PENDING' WHERE id = ?", (scan_id,))
    log_audit(scan_id, "EXCEPTION_REQUESTED", actor_role=requested_by, details=justification)
    return req_id


def list_exception_requests(status: str = None):
    with get_conn() as conn:
        base = """
                SELECT e.*, s.filename, s.verdict as scan_verdict, s.max_severity,
                       s.sql_text, s.findings_json, s.sandbox_status, s.sandbox_message
                FROM exception_requests e JOIN scans s ON e.scan_id = s.id
        """
        if status:
            rows = conn.execute(base + " WHERE e.status = ? ORDER BY e.id DESC", (status,)).fetchall()
        else:
            rows = conn.execute(base + " ORDER BY e.id DESC").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["findings"] = json.loads(d.get("findings_json") or "[]")
            except Exception:
                d["findings"] = []
            d["findings_count"] = len(d["findings"])
            # compact summary for UI
            sev_counts = {}
            for f in d["findings"]:
                sev = f.get("severity") or "UNKNOWN"
                sev_counts[sev] = sev_counts.get(sev, 0) + 1
            d["findings_summary"] = sev_counts
            # keep payload small-ish but include SQL for review
            d["sql_content"] = d.get("sql_text") or ""
            d.pop("findings_json", None)
            out.append(d)
        return out


def get_exception_request(req_id: int):
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM exception_requests WHERE id = ?", (req_id,)).fetchone()
        return dict(row) if row else None


def get_pending_exception_for_scan(scan_id: int):
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM exception_requests WHERE scan_id = ? AND status = 'PENDING' ORDER BY id DESC LIMIT 1",
            (scan_id,),
        ).fetchone()
        return dict(row) if row else None


def update_exception_justification(req_id: int, justification: str, requested_by: str = None):
    with get_conn() as conn:
        if requested_by:
            conn.execute(
                "UPDATE exception_requests SET justification = ?, requested_by = ? WHERE id = ?",
                (justification, requested_by, req_id),
            )
        else:
            conn.execute(
                "UPDATE exception_requests SET justification = ? WHERE id = ?",
                (justification, req_id),
            )
    log_audit(None, "EXCEPTION_JUSTIFICATION_UPDATED", actor_role=requested_by or "Developer", details=justification)


def resolve_exception_request(req_id: int, status: str, reviewed_by: str, review_note: str):
    now = utc_now()
    with get_conn() as conn:
        conn.execute(
            """
            UPDATE exception_requests
            SET status = ?, reviewed_by = ?, review_note = ?, reviewed_at = ?
            WHERE id = ?
            """,
            (status, reviewed_by, review_note, now, req_id),
        )
        row = conn.execute("SELECT scan_id FROM exception_requests WHERE id = ?", (req_id,)).fetchone()
        scan_id = row["scan_id"] if row else None
        if scan_id:
            if status == "APPROVED":
                conn.execute(
                    "UPDATE scans SET exception_status = 'APPROVED', approved_by = ?, approval_note = ?, verdict = 'APPROVED_WITH_EXCEPTION' WHERE id = ?",
                    (reviewed_by, review_note, scan_id),
                )
            elif status == "REJECTED":
                conn.execute(
                    "UPDATE scans SET exception_status = 'REJECTED', approved_by = ?, approval_note = ? WHERE id = ?",
                    (reviewed_by, review_note, scan_id),
                )
    if scan_id:
        log_audit(scan_id, f"EXCEPTION_{status}", actor_role=reviewed_by, details=review_note)
    return scan_id


def mark_false_positive(scan_id: int, value: bool, analyst_note: str = None):
    with get_conn() as conn:
        conn.execute(
            "UPDATE scans SET false_positive = ?, analyst_note = ? WHERE id = ?",
            (1 if value else 0, analyst_note, scan_id),
        )
    log_audit(scan_id, "FALSE_POSITIVE_MARKED" if value else "FALSE_POSITIVE_CLEARED", actor_role="Security / DBA Manager", details=analyst_note)


def compute_kpis():
    with get_conn() as conn:
        scans = conn.execute("SELECT * FROM scans").fetchall()
    scans = [dict(s) for s in scans]
    total = len(scans)
    blocked = sum(1 for s in scans if s["verdict"] == "BLOCKED")
    flagged = sum(1 for s in scans if s["verdict"] == "FLAGGED")
    approved = sum(1 for s in scans if s["verdict"] == "APPROVED")
    approved_exc = sum(1 for s in scans if s["verdict"] == "APPROVED_WITH_EXCEPTION")
    # Critical catch rate: scans with CRITICAL findings that were blocked / total scans with critical findings
    critical_scans = [s for s in scans if s.get("max_severity") == "CRITICAL"]
    critical_caught = [s for s in critical_scans if s["verdict"] in ("BLOCKED", "APPROVED_WITH_EXCEPTION")]
    critical_catch_rate = (len(critical_caught) / len(critical_scans) * 100) if critical_scans else 100.0
    # False positive rate: scans marked false_positive among scans that were blocked/flagged
    flagged_or_blocked = [s for s in scans if s["verdict"] in ("BLOCKED", "FLAGGED", "APPROVED_WITH_EXCEPTION")]
    false_pos = [s for s in flagged_or_blocked if s.get("false_positive")]
    false_positive_rate = (len(false_pos) / len(flagged_or_blocked) * 100) if flagged_or_blocked else 0.0
    avg_latency = (sum(s.get("latency_ms", 0) for s in scans) / total) if total else 0.0
    return {
        "total_scans": total,
        "blocked": blocked,
        "flagged": flagged,
        "approved": approved,
        "approved_with_exception": approved_exc,
        "critical_catch_rate": round(critical_catch_rate, 1),
        "false_positive_rate": round(false_positive_rate, 1),
        "avg_latency_ms": round(avg_latency, 1),
        "manual_review_minutes": 45,
        "automated_seconds": round(avg_latency / 1000, 2) if avg_latency else 0.5,
    }


def reset_demo_data():
    with get_conn() as conn:
        conn.execute("DELETE FROM audit_logs")
        conn.execute("DELETE FROM exception_requests")
        conn.execute("DELETE FROM scans")
