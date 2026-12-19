import importlib
import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient


# Ensure project root is importable
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


@pytest.fixture()
def client(tmp_path, monkeypatch):
    # Isolate database per test run
    db_path = tmp_path / "test_devsecops.db"
    monkeypatch.setenv("DEVSECOPS_DB_PATH", str(db_path))
    # Ensure no real oracle env leaks into tests (force simulated fallback if attempted)
    monkeypatch.delenv("ORACLE_USER", raising=False)
    monkeypatch.delenv("ORACLE_PASSWORD", raising=False)
    monkeypatch.setenv("ORACLE_HOST", "localhost")
    monkeypatch.setenv("ORACLE_PORT", "1521")
    monkeypatch.setenv("ORACLE_SERVICE", "FREEPDB1")

    # Reload modules so they pick up env / clean state
    import app.database as database
    import app.policy_engine as policy_engine
    import app.oracle_sandbox as oracle_sandbox
    import app.main as main

    importlib.reload(database)
    importlib.reload(policy_engine)
    importlib.reload(oracle_sandbox)
    importlib.reload(main)

    with TestClient(main.app) as c:
        yield c, main


def test_compliant_sql_is_approved(client):
    c, _ = client
    sql = """
    CREATE TABLE app_orders (
        order_id NUMBER PRIMARY KEY,
        customer_id NUMBER NOT NULL,
        created_at DATE DEFAULT SYSDATE
    );
    CREATE INDEX idx_orders_customer ON app_orders(customer_id);
    """
    r = c.post("/api/validate", json={"sql": sql, "filename": "ok.sql", "source": "test"})
    assert r.status_code == 200
    data = r.json()
    assert data["verdict"] == "APPROVED"
    assert data["findings"] == []
    assert data["sandbox"]["status"] in ("SIMULATED", "PASSED", "SKIPPED")  # simulated in test env
    # pipeline should include all steps
    names = [s["name"] for s in data["pipeline"]]
    assert "1. SQL Input" in names
    assert "5. Final Verdict" in names


def test_grant_dba_is_blocked(client):
    c, _ = client
    sql = "GRANT DBA TO app_admin;"
    r = c.post("/api/validate", json={"sql": sql, "filename": "grant.sql", "source": "test"})
    assert r.status_code == 200
    data = r.json()
    assert data["verdict"] == "BLOCKED"
    assert any(f["rule_id"] == "SEC-001" for f in data["findings"])
    assert data["max_severity"] == "CRITICAL"
    # blocked means sandbox skipped
    assert data["sandbox"]["status"] == "SKIPPED"


def test_drop_table_is_blocked(client):
    c, _ = client
    sql = "DROP TABLE legacy_orders;"
    r = c.post("/api/validate", json={"sql": sql, "filename": "drop.sql", "source": "test"})
    assert r.status_code == 200
    data = r.json()
    assert data["verdict"] == "BLOCKED"
    assert any(f["rule_id"] == "SEC-002" for f in data["findings"])
    # should have line number
    drop_finding = next(f for f in data["findings"] if f["rule_id"] == "SEC-002")
    assert drop_finding["line"] >= 1


def test_comment_only_drop_table_does_not_trigger_false_positive(client):
    c, _ = client
    sql = """
    -- DROP TABLE old_orders; this is just a comment
    /*
       DROP TABLE tmp_migration;
       TRUNCATE TABLE staging_data;
    */
    CREATE TABLE migration_log (
        id NUMBER PRIMARY KEY,
        note VARCHAR2(200)
    );
    """
    r = c.post("/api/validate", json={"sql": sql, "filename": "commented.sql", "source": "test"})
    assert r.status_code == 200
    data = r.json()
    assert data["verdict"] == "APPROVED"
    assert data["findings"] == []


def test_exception_approval_workflow(client):
    c, _ = client
    # 1) Submit a flagged migration (DROP COLUMN triggers SEC-005 FLAG)
    sql = "ALTER TABLE employees DROP COLUMN middle_name;"
    r = c.post("/api/validate", json={"sql": sql, "filename": "alter.sql", "source": "test"})
    assert r.status_code == 200
    scan = r.json()
    assert scan["verdict"] == "FLAGGED"
    scan_id = scan["id"]

    # 2) Developer submits exception request
    r = c.post("/api/exceptions", json={
        "scan_id": scan_id,
        "requested_by": "Developer",
        "justification": "Business approved cleanup with rollback plan."
    })
    assert r.status_code == 200
    req_id = r.json()["id"]

    # 3) Manager approves -> sandbox re-run and verdict becomes APPROVED_WITH_EXCEPTION
    r = c.post(f"/api/exceptions/{req_id}/approve", json={
        "reviewed_by": "Security / DBA Manager",
        "review_note": "Approved after review."
    }, headers={"X-User-Role": "Security / DBA Manager"})
    assert r.status_code == 200
    approved = r.json()
    assert approved["verdict"] == "APPROVED_WITH_EXCEPTION"
    assert "sandbox" in approved
    assert approved["sandbox"]["status"] in ("SIMULATED", "PASSED", "FAILED")

    # 4) Scan reflects updated status
    r = c.get(f"/api/scans/{scan_id}")
    assert r.status_code == 200
    detail = r.json()
    assert detail["verdict"] == "APPROVED_WITH_EXCEPTION"
    assert detail["exception_status"] == "APPROVED"
    assert detail["approved_by"] == "Security / DBA Manager"


def test_delete_without_where_is_blocked_but_delete_with_where_is_not(client):
    c, _ = client
    bad = "DELETE FROM temp_sessions;"
    r = c.post("/api/validate", json={"sql": bad, "filename": "delete.sql", "source": "test"})
    assert r.status_code == 200
    data = r.json()
    assert data["verdict"] == "BLOCKED"
    assert any(f["rule_id"] == "SEC-002" and "without WHERE" in f["message"] for f in data["findings"])

    good = "DELETE FROM temp_sessions WHERE session_id = 1;"
    r = c.post("/api/validate", json={"sql": good, "filename": "delete_ok.sql", "source": "test"})
    assert r.status_code == 200
    data = r.json()
    # should not be blocked by SEC-002 (may have no findings at all)
    assert not any(f["rule_id"] == "SEC-002" for f in data["findings"])
