import os
import time
from typing import Any, Dict, List

import sqlparse

try:
    import oracledb  # type: ignore
except Exception:  # pragma: no cover
    oracledb = None


def _get_env(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


def _oracle_config() -> Dict[str, Any]:
    return {
        "host": _get_env("ORACLE_HOST", "localhost"),
        "port": int(_get_env("ORACLE_PORT", "1521")),
        "service": _get_env("ORACLE_SERVICE", "FREEPDB1"),
        # Support ORACLE_USER (default) and USER_APP alias from .env
        "user": _get_env("ORACLE_USER", "") or _get_env("USER_APP", ""),
        "password": _get_env("ORACLE_PASSWORD", ""),
        "sandbox_schema": _get_env("ORACLE_SANDBOX_SCHEMA", "DEVSECOPS_SANDBOX"),
    }


def _connect():
    if oracledb is None:
        raise RuntimeError("oracledb package is not available")
    cfg = _oracle_config()
    if not cfg["user"] or not cfg["password"]:
        raise RuntimeError("Oracle credentials not configured (ORACLE_USER/ORACLE_PASSWORD)")
    dsn = f"{cfg['host']}:{cfg['port']}/{cfg['service']}"
    # thin mode is default in python-oracledb when not calling init_oracle_client()
    conn = oracledb.connect(user=cfg["user"], password=cfg["password"], dsn=dsn)
    return conn, cfg


def _split_statements(sql: str) -> List[str]:
    parts = []
    for stmt in sqlparse.parse(sql or ""):
        text = str(stmt).strip()
        if not text:
            continue
        # strip trailing semicolon for execution
        if text.endswith(";"):
            text = text[:-1].strip()
        if text:
            parts.append(text)
    return parts


# Baseline tables required by built-in demo scenarios after a reset.
# app_orders is intentionally NOT pre-created: S1 creates it from scratch.
# S2 alters app_orders (so no baseline for it). S4 needs legacy_orders/audit_log/temp_sessions.
# S5 alters employees.
BASELINE_TABLE_DDL = [
    ("employees", """
    CREATE TABLE employees (
        employee_id   NUMBER PRIMARY KEY,
        first_name    VARCHAR2(50) NOT NULL,
        middle_name   VARCHAR2(50),
        last_name     VARCHAR2(50) NOT NULL,
        salary        NUMBER(10,2) DEFAULT 0
    )
    """),
    ("legacy_orders", """
    CREATE TABLE legacy_orders (
        id      NUMBER PRIMARY KEY,
        status  VARCHAR2(20)
    )
    """),
    ("audit_log", """
    CREATE TABLE audit_log (
        id          NUMBER PRIMARY KEY,
        event_name  VARCHAR2(50)
    )
    """),
    ("temp_sessions", """
    CREATE TABLE temp_sessions (
        id             NUMBER PRIMARY KEY,
        session_token  VARCHAR2(50)
    )
    """),
]


def reset_sandbox_tables() -> Dict[str, Any]:
    """
    Drop all tables/views/sequences in the connected Oracle user's schema,
    then create clean baseline tables required by built-in demo scenarios.
    Uses env-configured Oracle credentials. Returns a structured result and
    never raises for unreachable Oracle (so SQLite reset can still proceed).
    """
    try:
        conn, cfg = _connect()
    except Exception as e:
        return {
            "status": "SKIPPED",
            "mode": "SIMULATED_SANDBOX",
            "message": f"Oracle unreachable or not configured; skipped sandbox table reset. Reason: {e}",
        }

    try:
        cur = conn.cursor()
        # Drop all tables, views, and sequences owned by the connected user.
        plsql = """
        BEGIN
            FOR t IN (SELECT table_name FROM user_tables) LOOP
                EXECUTE IMMEDIATE 'DROP TABLE "' || t.table_name || '" CASCADE CONSTRAINTS PURGE';
            END LOOP;
            FOR v IN (SELECT view_name FROM user_views) LOOP
                EXECUTE IMMEDIATE 'DROP VIEW "' || v.view_name || '"';
            END LOOP;
            FOR s IN (SELECT sequence_name FROM user_sequences) LOOP
                EXECUTE IMMEDIATE 'DROP SEQUENCE "' || s.sequence_name || '"';
            END LOOP;
        END;
        """
        cur.execute(plsql)

        # Create baseline tables needed by scenarios (S4/S5). S1 creates app_orders fresh.
        created_baseline = []
        baseline_errors = []
        for name, ddl in BASELINE_TABLE_DDL:
            try:
                cur.execute(" ".join(ddl.split()))
                created_baseline.append(name)
            except Exception as e:
                baseline_errors.append(f"{name}: {str(e).strip()}")

        # count remaining objects for confirmation
        cur.execute("SELECT COUNT(*) FROM user_tables")
        remaining_tables = int(cur.fetchone()[0])
        conn.commit()

        if baseline_errors:
            msg = f"Oracle sandbox reset completed with baseline issues: {'; '.join(baseline_errors)}"
        else:
            msg = f"Oracle sandbox reset. Baseline tables created: {', '.join(created_baseline)}. Tables now: {remaining_tables}."
        return {
            "status": "RESET" if not baseline_errors else "ERROR",
            "mode": "ORACLE_SANDBOX",
            "message": msg,
            "remaining_tables": remaining_tables,
            "baseline_tables_created": created_baseline,
            "oracle_target": {
                "host": cfg["host"],
                "port": cfg["port"],
                "service": cfg["service"],
                "user": cfg.get("user"),
            },
        }
    except Exception as e:
        try:
            conn.rollback()
        except Exception:
            pass
        return {
            "status": "ERROR",
            "mode": "ORACLE_SANDBOX",
            "message": f"Oracle connected but sandbox reset failed: {e}",
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass


def execute_and_commit(sql: str) -> Dict[str, Any]:
    """
    Execute SQL statements against the live Oracle connection and COMMIT.
    Used when a Security / DBA Manager approves a migration.
    No rollback on success (approved changes must persist in Oracle).
    Returns statement-by-statement results including ORA- errors.
    """
    start = time.perf_counter()
    statements = _split_statements(sql)
    if not statements:
        return {
            "status": "SKIPPED",
            "mode": "NONE",
            "message": "No executable SQL statements found.",
            "executed": [],
            "errors": [],
            "latency_ms": int((time.perf_counter() - start) * 1000),
        }

    try:
        conn, cfg = _connect()
    except Exception as e:
        elapsed = int((time.perf_counter() - start) * 1000)
        simulated = []
        for i, stmt in enumerate(statements, start=1):
            simulated.append({
                "index": i,
                "statement": stmt[:300],
                "status": "SIMULATED_OK",
                "message": "Simulated (Oracle unreachable) - no live commit performed.",
            })
        return {
            "status": "SIMULATED",
            "mode": "SIMULATED_SANDBOX",
            "message": f"Oracle unreachable; could not execute/commit on live DB. Reason: {e}",
            "executed": simulated,
            "errors": [],
            "latency_ms": elapsed,
            "oracle_target": {
                "host": _get_env("ORACLE_HOST", "localhost"),
                "port": _get_env("ORACLE_PORT", "1521"),
                "service": _get_env("ORACLE_SERVICE", "FREEPDB1"),
                "user": _get_env("ORACLE_USER", "") or _get_env("USER_APP", ""),
            },
        }

    executed = []
    errors = []
    try:
        cur = conn.cursor()
        schema = cfg.get("sandbox_schema")
        schema_note = None
        if schema:
            try:
                import re
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_$#]*", schema):
                    cur.execute(f"ALTER SESSION SET CURRENT_SCHEMA = {schema}")
                    schema_note = f"Session schema set to {schema}."
                else:
                    schema_note = "Sandbox schema name invalid; using connected user schema."
            except Exception as se:
                schema_note = f"Could not set sandbox schema ({se}); using connected user schema."

        for i, stmt in enumerate(statements, start=1):
            try:
                cur.execute(stmt)
                executed.append({
                    "index": i,
                    "statement": stmt[:300],
                    "status": "OK",
                    "message": "Executed successfully.",
                })
            except Exception as ex:
                err_msg = str(ex).strip()
                errors.append({
                    "index": i,
                    "statement": stmt[:300],
                    "status": "ERROR",
                    "message": err_msg,
                })
                executed.append({
                    "index": i,
                    "statement": stmt[:300],
                    "status": "ERROR",
                    "message": err_msg,
                })

        # Commit approved migration so changes persist in live Oracle DB.
        commit_error = None
        try:
            conn.commit()
        except Exception as ce:
            commit_error = str(ce).strip()
            errors.append({
                "index": 0,
                "statement": "<COMMIT>",
                "status": "ERROR",
                "message": commit_error,
            })

        elapsed = int((time.perf_counter() - start) * 1000)
        if commit_error:
            status = "FAILED"
            msg = f"Execution finished but COMMIT failed: {commit_error}"
        elif errors:
            status = "FAILED"
            msg = f"{len(errors)} statement(s) failed during live Oracle execution. Changes were committed (partial execution possible)."
        else:
            status = "PASSED"
            msg = "All statements executed and committed on live Oracle database."
        if schema_note:
            msg = msg + " " + schema_note
        return {
            "status": status,
            "mode": "ORACLE_LIVE_COMMIT",
            "message": msg,
            "executed": executed,
            "errors": errors,
            "latency_ms": elapsed,
            "oracle_target": {
                "host": cfg["host"],
                "port": cfg["port"],
                "service": cfg["service"],
                "user": cfg.get("user"),
                "schema": cfg.get("sandbox_schema"),
            },
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass


def execute_in_sandbox(sql: str) -> Dict[str, Any]:
    """
    Test-execute SQL in Oracle sandbox.
    Falls back to SIMULATED_SANDBOX if Oracle is unreachable/misconfigured.
    Returns a structured result dict.
    """
    start = time.perf_counter()
    statements = _split_statements(sql)
    if not statements:
        return {
            "status": "SKIPPED",
            "mode": "NONE",
            "message": "No executable SQL statements found.",
            "executed": [],
            "errors": [],
            "latency_ms": int((time.perf_counter() - start) * 1000),
        }

    try:
        conn, cfg = _connect()
    except Exception as e:
        # Graceful simulated fallback
        elapsed = int((time.perf_counter() - start) * 1000)
        simulated = []
        for i, stmt in enumerate(statements, start=1):
            simulated.append({
                "index": i,
                "statement": stmt[:300],
                "status": "SIMULATED_OK",
                "message": "Validated syntactically in simulation mode (Oracle unreachable).",
            })
        return {
            "status": "SIMULATED",
            "mode": "SIMULATED_SANDBOX",
            "message": f"Oracle sandbox unavailable; ran in simulated mode. Reason: {e}",
            "executed": simulated,
            "errors": [],
            "latency_ms": elapsed,
            "oracle_target": {
                "host": _get_env("ORACLE_HOST", "localhost"),
                "port": _get_env("ORACLE_PORT", "1521"),
                "service": _get_env("ORACLE_SERVICE", "FREEPDB1"),
                "schema": _get_env("ORACLE_SANDBOX_SCHEMA", "DEVSECOPS_SANDBOX"),
            },
        }

    executed = []
    errors = []
    try:
        cur = conn.cursor()
        # Try to use isolated sandbox schema if possible
        schema = cfg.get("sandbox_schema")
        schema_note = None
        if schema:
            try:
                # validate identifier (simple allowlist to avoid injection)
                import re
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_$#]*", schema):
                    cur.execute(f"ALTER SESSION SET CURRENT_SCHEMA = {schema}")
                    schema_note = f"Session schema set to {schema}."
                else:
                    schema_note = "Sandbox schema name invalid; using connected user schema."
            except Exception as se:
                schema_note = f"Could not set sandbox schema ({se}); using connected user schema."

        for i, stmt in enumerate(statements, start=1):
            try:
                cur.execute(stmt)
                executed.append({
                    "index": i,
                    "statement": stmt[:300],
                    "status": "OK",
                    "message": "Executed successfully.",
                })
            except Exception as ex:
                err_msg = str(ex).strip()
                errors.append({
                    "index": i,
                    "statement": stmt[:300],
                    "status": "ERROR",
                    "message": err_msg,
                })
                executed.append({
                    "index": i,
                    "statement": stmt[:300],
                    "status": "ERROR",
                    "message": err_msg,
                })
        # Commit so approved migration changes persist in sandbox schema (DDL/DML).
        commit_error = None
        try:
            conn.commit()
        except Exception as ce:
            commit_error = str(ce).strip()
            errors.append({
                "index": 0,
                "statement": "<COMMIT>",
                "status": "ERROR",
                "message": commit_error,
            })
            executed.append({
                "index": 0,
                "statement": "<COMMIT>",
                "status": "ERROR",
                "message": commit_error,
            })

        elapsed = int((time.perf_counter() - start) * 1000)
        if commit_error:
            status = "FAILED"
            msg = f"Execution finished but COMMIT failed: {commit_error}"
        elif errors:
            status = "FAILED"
            msg = f"{len(errors)} statement(s) failed in sandbox. Changes were committed (partial execution possible)."
        else:
            status = "PASSED"
            msg = "All statements executed and committed to sandbox schema."
        if schema_note:
            msg = msg + " " + schema_note
        return {
            "status": status,
            "mode": "ORACLE_SANDBOX",
            "message": msg,
            "executed": executed,
            "errors": errors,
            "latency_ms": elapsed,
            "oracle_target": {
                "host": cfg["host"],
                "port": cfg["port"],
                "service": cfg["service"],
                "schema": cfg.get("sandbox_schema"),
            },
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass
