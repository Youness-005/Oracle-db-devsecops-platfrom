from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_RULES_PATH = BASE_DIR / "config" / "rules.yaml"


class PolicyEngine:
    def __init__(self, rules_path: Optional[Path] = None):
        self.rules_path = Path(rules_path) if rules_path else DEFAULT_RULES_PATH
        self.rules: List[Dict[str, Any]] = []
        self.load_rules()

    def load_rules(self) -> List[Dict[str, Any]]:
        if not self.rules_path.exists():
            self.rules = []
            return self.rules
        with open(self.rules_path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
        self.rules = data.get("rules", [])
        # normalize
        for r in self.rules:
            r.setdefault("enabled", True)
            r.setdefault("severity", "MEDIUM")
            r.setdefault("action", "FLAG")
            r.setdefault("patterns", [])
        return self.rules

    def save_rules(self):
        self.rules_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.rules_path, "w", encoding="utf-8") as f:
            yaml.safe_dump({"rules": self.rules}, f, sort_keys=False, allow_unicode=True, width=120)

    def get_rules(self) -> List[Dict[str, Any]]:
        return self.rules

    def get_rule(self, rule_id: str) -> Optional[Dict[str, Any]]:
        for r in self.rules:
            if r.get("id") == rule_id:
                return r
        return None

    def toggle_rule(self, rule_id: str, enabled: bool) -> Optional[Dict[str, Any]]:
        rule = self.get_rule(rule_id)
        if not rule:
            return None
        rule["enabled"] = bool(enabled)
        self.save_rules()
        return rule

    def reset_rules_to_active(self) -> List[Dict[str, Any]]:
        """Enable all rules and persist to YAML (used by demo reset).

        Preserves custom rules (e.g. SEC-006+) already in rules.yaml; does NOT
        overwrite the file with only built-in SEC-001..SEC-005 rules.
        """
        # Reload from disk to preserve any custom rules that exist on disk.
        self.load_rules()
        for r in self.rules:
            r["enabled"] = True
        self.save_rules()
        return self.rules

    def add_rule(self, rule: Dict[str, Any]) -> Dict[str, Any]:
        required = ["id", "name", "severity", "action", "description", "remediation", "patterns"]
        for k in required:
            if k not in rule:
                raise ValueError(f"Missing field: {k}")
        rule["id"] = str(rule["id"]).strip().upper()
        if not rule["id"]:
            raise ValueError("Rule id is required")
        if self.get_rule(rule["id"]):
            raise ValueError(f"Rule {rule['id']} already exists")
        rule["enabled"] = bool(rule.get("enabled", True))
        rule["severity"] = str(rule["severity"]).upper()
        rule["action"] = str(rule["action"]).upper()
        if rule["severity"] not in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
            raise ValueError("Invalid severity")
        if rule["action"] not in {"BLOCK", "FLAG"}:
            raise ValueError("Invalid action")
        pats = []
        for p in rule.get("patterns", []):
            if isinstance(p, str):
                pats.append({"pattern": p, "message": rule["name"]})
            elif isinstance(p, dict) and p.get("pattern"):
                pats.append({"pattern": p["pattern"], "message": p.get("message", rule["name"]), "match_type": p.get("match_type", "regex")})
        if not pats:
            raise ValueError("At least one pattern is required")
        rule["patterns"] = pats
        self.rules.append(rule)
        self.save_rules()
        return rule

    def evaluate(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Determine verdict from findings.
        - Any BLOCK finding => BLOCKED
        - Else any FLAG finding => FLAGGED
        - Else => APPROVED
        """
        block_findings = [f for f in findings if f.get("action") == "BLOCK"]
        flag_findings = [f for f in findings if f.get("action") == "FLAG"]

        if block_findings:
            verdict = "BLOCKED"
        elif flag_findings:
            verdict = "FLAGGED"
        else:
            verdict = "APPROVED"

        # severity summary
        sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
        max_severity = None
        for f in findings:
            s = f.get("severity")
            if s and (max_severity is None or sev_rank.get(s, 0) > sev_rank.get(max_severity, 0)):
                max_severity = s

        return {
            "verdict": verdict,
            "max_severity": max_severity,
            "block_count": len(block_findings),
            "flag_count": len(flag_findings),
            "total_findings": len(findings),
        }
