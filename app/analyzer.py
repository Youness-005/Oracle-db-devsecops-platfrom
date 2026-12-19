import re
from typing import Any, Dict, List

import sqlparse


def strip_sql_comments(sql: str) -> str:
    """Remove -- and /* */ comments while preserving newlines so line numbers stay stable."""
    if not sql:
        return ""
    result = []
    i = 0
    n = len(sql)
    in_single = False
    in_double = False
    while i < n:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""
        # handle string literals (single quotes) to avoid stripping inside strings
        if in_single:
            result.append(ch)
            if ch == "'" and nxt == "'":
                # escaped quote ''
                result.append(nxt)
                i += 2
                continue
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            result.append(ch)
            if ch == '"' and nxt == '"':
                result.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue

        if ch == "'":
            in_single = True
            result.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            result.append(ch)
            i += 1
            continue

        # line comment --
        if ch == "-" and nxt == "-":
            # consume until newline, preserve newline
            while i < n and sql[i] != "\n":
                result.append(" ")  # preserve columns roughly / keep length
                i += 1
            continue
        # block comment /* */
        if ch == "/" and nxt == "*":
            result.append(" ")
            result.append(" ")
            i += 2
            while i < n:
                if sql[i] == "*" and i + 1 < n and sql[i + 1] == "/":
                    result.append(" ")
                    result.append(" ")
                    i += 2
                    break
                if sql[i] == "\n":
                    result.append("\n")  # preserve line number
                else:
                    result.append(" ")
                i += 1
            continue

        result.append(ch)
        i += 1
    return "".join(result)


def _line_number(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _get_line_snippet(original_lines: List[str], line_no: int) -> str:
    if 1 <= line_no <= len(original_lines):
        return original_lines[line_no - 1].rstrip()
    return ""


def split_statements(stripped_sql: str) -> List[Dict[str, Any]]:
    """Split SQL into statements with approximate line numbers."""
    statements = []
    parsed = sqlparse.parse(stripped_sql)
    for stmt in parsed:
        text = str(stmt).strip()
        if not text:
            continue
        # find the start position of this statement in stripped_sql
        # use a simple search with a cursor
        statements.append({"text": text})
    # compute line numbers by scanning
    # We'll walk through stripped_sql and locate each statement
    cursor = 0
    result = []
    for stmt in parsed:
        raw = str(stmt)
        if not raw.strip():
            # advance cursor past empty
            idx = stripped_sql.find(raw, cursor)
            if idx != -1:
                cursor = idx + len(raw)
            continue
        # find statement start (first non-whitespace char of stmt)
        stripped_stmt = raw.strip()
        # locate
        idx = stripped_sql.find(stripped_stmt, cursor)
        if idx == -1:
            # fallback: try looser search
            idx = stripped_sql.find(stripped_stmt)
        if idx == -1:
            start_line = 1
        else:
            start_line = _line_number(stripped_sql, idx)
            cursor = idx + len(stripped_stmt)
        result.append({
            "text": stripped_stmt,
            "start_line": start_line,
            "end_line": start_line + stripped_stmt.count("\n"),
        })
    return result


def analyze_sql(sql: str, rules: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Analyze SQL against rules. Returns findings and metadata.
    Comments are stripped before matching to avoid false positives.
    """
    original = sql or ""
    original_lines = original.splitlines()
    stripped = strip_sql_comments(original)
    statements = split_statements(stripped)

    findings: List[Dict[str, Any]] = []
    seen = set()  # dedupe (rule_id, line, message)

    def add_finding(rule, message, line_no, snippet, statement_text=None):
        key = (rule["id"], line_no, message)
        if key in seen:
            return
        seen.add(key)
        findings.append({
            "rule_id": rule["id"],
            "rule_name": rule.get("name"),
            "severity": rule.get("severity", "MEDIUM"),
            "action": rule.get("action", "FLAG"),
            "line": line_no,
            "message": message,
            "snippet": snippet.strip() if snippet else "",
            "remediation": rule.get("remediation", ""),
            "description": rule.get("description", ""),
        })

    # 1) Statement-level checks (best for DELETE without WHERE, and also gives context)
    for stmt in statements:
        stmt_text = stmt["text"]
        stmt_upper = stmt_text.upper()
        stmt_start = stmt.get("start_line", 1)
        # build a line-offset map within statement
        stmt_lines = stmt_text.splitlines()
        for rule in rules:
            if not rule.get("enabled", True):
                continue
            for p in rule.get("patterns", []):
                pattern = p.get("pattern", "")
                message = p.get("message", rule.get("name"))
                match_type = p.get("match_type", "regex")

                if match_type == "delete_without_where":
                    # Match DELETE FROM ... that has no WHERE in the same statement
                    if re.search(r'\bDELETE\s+FROM\b', stmt_text, re.IGNORECASE):
                        # ignore if WHERE exists
                        if not re.search(r'\bWHERE\b', stmt_text, re.IGNORECASE):
                            # find the line of DELETE FROM within statement
                            m = re.search(r'\bDELETE\s+FROM\b', stmt_text, re.IGNORECASE)
                            line_offset = stmt_text[:m.start()].count("\n") if m else 0
                            line_no = stmt_start + line_offset
                            add_finding(rule, message, line_no, _get_line_snippet(original_lines, line_no) or stmt_lines[min(line_offset, len(stmt_lines)-1)] if stmt_lines else "", stmt_text)
                    continue

                # default: regex match against statement text
                try:
                    regex = re.compile(pattern, re.IGNORECASE | re.DOTALL)
                except re.error:
                    # fallback: literal
                    regex = re.compile(re.escape(pattern), re.IGNORECASE)

                for m in regex.finditer(stmt_text):
                    line_offset = stmt_text[:m.start()].count("\n")
                    line_no = stmt_start + line_offset
                    snippet = _get_line_snippet(original_lines, line_no)
                    if not snippet:
                        # use statement line
                        if 0 <= line_offset < len(stmt_lines):
                            snippet = stmt_lines[line_offset]
                    add_finding(rule, message, line_no, snippet, stmt_text)

    # sort findings by line then rule
    findings.sort(key=lambda f: (f.get("line", 0), f.get("rule_id", "")))

    # determine max severity
    sev_rank = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1, "LOW": 0, None: -1}
    max_sev = None
    for f in findings:
        if sev_rank.get(f["severity"], -1) > sev_rank.get(max_sev, -1):
            max_sev = f["severity"]

    return {
        "findings": findings,
        "max_severity": max_sev,
        "statement_count": len(statements),
        "stripped_sql": stripped,
        "statements": [{"start_line": s["start_line"], "end_line": s["end_line"], "text": s["text"][:500]} for s in statements],
    }
