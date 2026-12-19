#!/usr/bin/env python3
"""
CI pipeline security gate for Oracle SQL migrations.

Usage:
  python scripts/ci_check.py path/to/migration.sql --api http://localhost:8000

Exits:
  0 - APPROVED (or APPROVED_WITH_EXCEPTION)
  1 - BLOCKED / FLAGGED / error
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path


def post_validate(api_base: str, sql: str, filename: str) -> dict:
    url = api_base.rstrip("/") + "/api/validate"
    payload = json.dumps({"sql": sql, "filename": filename, "source": "ci"}).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def format_report(result: dict) -> str:
    lines = []
    lines.append("=" * 72)
    lines.append("  Oracle SQL DevSecOps - CI Security Validation Report")
    lines.append("=" * 72)
    lines.append(f"Scan ID:      {result.get('id')}")
    lines.append(f"File:         {result.get('filename')}")
    lines.append(f"Verdict:      {result.get('verdict')}")
    lines.append(f"Max Severity: {result.get('max_severity') or 'NONE'}")
    lines.append(f"Latency:      {result.get('latency_ms')} ms")
    sandbox = result.get("sandbox") or {}
    lines.append(f"Sandbox:      {sandbox.get('status')} ({sandbox.get('mode')})")
    lines.append("")
    findings = result.get("findings") or []
    if not findings:
        lines.append("Findings:     none")
    else:
        lines.append(f"Findings ({len(findings)}):")
        for i, f in enumerate(findings, start=1):
            lines.append("-" * 72)
            lines.append(f"  [{i}] {f.get('rule_id')} ({f.get('severity')} / {f.get('action')}) line {f.get('line')}")
            lines.append(f"      Message:     {f.get('message')}")
            snippet = (f.get("snippet") or "").strip()
            if snippet:
                lines.append(f"      Snippet:     {snippet}")
            lines.append(f"      Remediation: {f.get('remediation')}")
    lines.append("=" * 72)
    verdict = result.get("verdict")
    if verdict in ("APPROVED", "APPROVED_WITH_EXCEPTION"):
        lines.append("RESULT: PASS - migration approved for pipeline.")
    else:
        lines.append("RESULT: FAIL - migration blocked/flagged by security policy.")
    lines.append("=" * 72)
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="CI security gate for Oracle SQL migrations")
    parser.add_argument("sql_file", help="Path to .sql migration file")
    parser.add_argument("--api", default="http://localhost:8000", help="Base URL of DevSecOps API (default: http://localhost:8000)")
    args = parser.parse_args()

    path = Path(args.sql_file)
    if not path.exists():
        print(f"ERROR: SQL file not found: {path}", file=sys.stderr)
        return 1

    sql = path.read_text(encoding="utf-8")
    try:
        result = post_validate(args.api, sql, path.name)
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        print(f"ERROR: API returned HTTP {e.code}: {body}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"ERROR: Could not contact DevSecOps API at {args.api}: {e}", file=sys.stderr)
        return 1

    print(format_report(result))

    verdict = result.get("verdict")
    if verdict in ("APPROVED", "APPROVED_WITH_EXCEPTION"):
        return 0
    # BLOCKED or FLAGGED (without approved exception) -> fail pipeline
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
