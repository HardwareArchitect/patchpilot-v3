from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any, Dict, List


class WebScannerAgent:
    TEXT_EXTENSIONS = {
        ".html",
        ".htm",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".css",
        ".xml",
        ".txt",
    }

    def __init__(self) -> None:
        self.rules = [
            {
                "rule_id": "PP-WEB-001",
                "title": "Inline event handler detected",
                "severity": "medium",
                "description": "Inline handlers increase XSS risk.",
                "fix_hint": "Remove inline handlers and bind via script.",
                "vuln_type": "inline_event_handler",
                "pattern": re.compile(
                    r"\bon(?:click|load|error|mouseover|focus|submit|change|input)\s*=",
                    re.IGNORECASE,
                ),
            },
            {
                "rule_id": "PP-WEB-002",
                "title": "Dangerous innerHTML usage detected",
                "severity": "high",
                "description": "innerHTML may introduce DOM XSS.",
                "fix_hint": "Prefer textContent or safe templating.",
                "vuln_type": "dangerous_dom_sink",
                "pattern": re.compile(r"\binnerHTML\s*=", re.IGNORECASE),
            },
            {
                "rule_id": "PP-WEB-003",
                "title": "eval usage detected",
                "severity": "high",
                "description": "eval may allow code injection.",
                "fix_hint": "Use JSON.parse or strict parsing.",
                "vuln_type": "eval_usage",
                "pattern": re.compile(r"\beval\s*\(", re.IGNORECASE),
            },
            {
                "rule_id": "PP-WEB-004",
                "title": "Insecure HTTP reference detected",
                "severity": "medium",
                "description": "HTTP resources may be tampered with.",
                "fix_hint": "Prefer HTTPS.",
                "vuln_type": "insecure_transport",
                "pattern": re.compile(r"http://[^\s\"'<>]+", re.IGNORECASE),
            },
            {
                "rule_id": "PP-WEB-005",
                "title": "Inline script block detected",
                "severity": "medium",
                "description": "Inline scripts complicate CSP and increase injection surface.",
                "fix_hint": "Move scripts to external files where practical.",
                "vuln_type": "inline_script",
                "pattern": re.compile(
                    r"<script\b[^>]*>(.*?)</script>",
                    re.IGNORECASE | re.DOTALL,
                ),
            },
        ]

    def _id(self, file_path: str, rule_id: str, line: int, text: str) -> str:
        raw = f"{file_path}|{rule_id}|{line}|{text[:80]}"
        return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:12]

    def _scan_file(self, path: Path, root: Path) -> List[Dict[str, Any]]:
        if path.suffix.lower() not in self.TEXT_EXTENSIONS:
            return []

        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            return []

        findings: List[Dict[str, Any]] = []
        rel = str(path.relative_to(root))

        for rule in self.rules:
            for match in rule["pattern"].finditer(content):
                start, end = match.span()
                line = content.count("\n", 0, start) + 1

                findings.append(
                    {
                        "id": self._id(rel, rule["rule_id"], line, match.group(0)),
                        "artifact_type": "web",
                        "rule_id": rule["rule_id"],
                        "title": rule["title"],
                        "severity": rule["severity"],
                        "description": rule["description"],
                        "fix_hint": rule["fix_hint"],
                        "vuln_type": rule["vuln_type"],
                        "file_path": rel,
                        "line": line,
                        "matched_text": match.group(0)[:300],
                        "context": content[max(0, start - 120): min(len(content), end + 120)][:600],
                        "agent": "web_scanner",
                    }
                )

        return findings

    def scan(self, root: Path) -> Dict[str, Any]:
        findings: List[Dict[str, Any]] = []
        scanned_files = 0

        for path in root.rglob("*"):
            if path.is_file():
                scanned_files += 1
                findings.extend(self._scan_file(path, root))

        return {
            "agent": "web_scanner",
            "artifact_type": "web",
            "finding_count": len(findings),
            "scanned_files": scanned_files,
            "findings": findings,
        }