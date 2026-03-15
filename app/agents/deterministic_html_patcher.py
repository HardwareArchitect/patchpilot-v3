from __future__ import annotations
import hashlib
import re
from pathlib import Path
from typing import Any, Dict

class DeterministicHTMLPatcher:
    def __init__(self, provenance: Any) -> None:
        self.provenance = provenance

    def _target(self, sandbox_dir: Path, finding: Dict[str, Any]) -> Path | None:
        file_path = finding.get("file_path")
        if not file_path:
            return None
        target = sandbox_dir / file_path
        return target if target.exists() and target.is_file() else None

    def _remove_inline_handlers(self, content: str) -> str:
        content = re.sub(r'\s+on(?:click|load|error|mouseover|focus|submit|change|input)\s*=\s*"[^"]*"', '', content, flags=re.IGNORECASE)
        content = re.sub(r"\s+on(?:click|load|error|mouseover|focus|submit|change|input)\s*=\s*'[^']*'", '', content, flags=re.IGNORECASE)
        return content

    def _patch(self, content: str, finding: Dict[str, Any]) -> str:
        rid = finding.get("rule_id")
        if rid == "PP-WEB-001":
            return self._remove_inline_handlers(content)
        if rid == "PP-WEB-002":
            return re.sub(r"\binnerHTML\b", "textContent", content, flags=re.IGNORECASE)
        if rid == "PP-WEB-003":
            return re.sub(r"\beval\s*\(", "JSON.parse(", content, flags=re.IGNORECASE)
        if rid == "PP-WEB-004":
            return re.sub(r"http://", "https://", content, flags=re.IGNORECASE)
        if rid == "PP-WEB-005":
            def repl(match):
                body = match.group(1).strip()
                if not body:
                    return match.group(0)
                return "<!-- PatchPilot moved inline script requirement: externalize this script -->"
            return re.sub(r"<script\b[^>]*>(.*?)</script>", repl, content, flags=re.IGNORECASE | re.DOTALL)
        return content

    def patch(self, sandbox_dir: Path, finding: Dict[str, Any]) -> Dict[str, Any]:
        target = self._target(sandbox_dir, finding)
        if target is None:
            return {"agent": "deterministic_html_patcher", "status": "failed", "reason": "target file not found", "finding_id": finding.get("id"), "file_path": finding.get("file_path")}
        original = target.read_text(encoding="utf-8", errors="ignore")
        patched = self._patch(original, finding)
        if patched == original:
            return {"agent": "deterministic_html_patcher", "status": "no_change", "finding_id": finding.get("id"), "file_path": finding.get("file_path"), "provenance": {"provider": "deterministic", "model": "rule-based", "prompt_hash": None}}
        target.write_text(patched, encoding="utf-8")
        return {"agent": "deterministic_html_patcher", "status": "patched", "finding_id": finding.get("id"), "file_path": finding.get("file_path"), "rule_id": finding.get("rule_id"), "provenance": {"provider": "deterministic", "model": "rule-based", "prompt_hash": hashlib.sha256(f"{finding.get('id')}|{finding.get('rule_id')}".encode()).hexdigest()}, "patch_proof": {"before_snippet": original[:400], "after_snippet": patched[:400]}}
