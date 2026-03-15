from __future__ import annotations
import json
import re
from pathlib import Path
from typing import Dict
import requests

class OllamaPatcher:
    def __init__(self, model: str = "phi3:mini", endpoint: str = "http://127.0.0.1:11434/api/generate", timeout: int = 90) -> None:
        self.model = model
        self.endpoint = endpoint
        self.timeout = timeout

    def _build_prompt(self, original: str, finding: Dict[str, object]) -> str:
        return f"""You are a secure code remediation assistant.
Return only the patched file content.
Do not use markdown fences.
Make the smallest safe change.

Finding:
{json.dumps(finding, indent=2)}

Original content:
{original}
"""

    def _extract(self, payload: Dict[str, object]) -> str:
        if isinstance(payload.get("response"), str):
            return payload["response"]
        message = payload.get("message")
        if isinstance(message, dict) and isinstance(message.get("content"), str):
            return message["content"]
        return ""

    def patch(self, sandbox_dir: Path, finding: Dict[str, object]) -> Dict[str, object]:
        file_path = finding.get("file_path")
        if not file_path:
            return {"agent": "ollama_patcher", "status": "failed", "reason": "missing file_path", "finding_id": finding.get("id")}
        target = sandbox_dir / str(file_path)
        if not target.exists():
            return {"agent": "ollama_patcher", "status": "failed", "reason": "target missing", "finding_id": finding.get("id"), "file_path": file_path}
        original = target.read_text(encoding="utf-8", errors="ignore")
        prompt = self._build_prompt(original, finding)
        try:
            res = requests.post(self.endpoint, json={"model": self.model, "prompt": prompt, "stream": False}, timeout=self.timeout)
            res.raise_for_status()
            patched = self._extract(res.json()).strip()
            patched = re.sub(r"^```[a-zA-Z]*\s*|\s*```$", "", patched, flags=re.DOTALL).strip()
            if not patched:
                return {"agent": "ollama_patcher", "status": "failed", "reason": "empty patch response", "finding_id": finding.get("id"), "file_path": file_path}
            if patched == original:
                return {"agent": "ollama_patcher", "status": "no_change", "finding_id": finding.get("id"), "file_path": file_path, "provenance": {"provider": "ollama", "model": self.model, "prompt_hash": None}}
            target.write_text(patched, encoding="utf-8")
            return {"agent": "ollama_patcher", "status": "patched", "finding_id": finding.get("id"), "file_path": file_path, "rule_id": finding.get("rule_id"), "provenance": {"provider": "ollama", "model": self.model, "prompt_hash": None}, "patch_proof": {"before_snippet": original[:400], "after_snippet": patched[:400]}}
        except Exception as exc:
            return {"agent": "ollama_patcher", "status": "failed", "reason": str(exc), "finding_id": finding.get("id"), "file_path": file_path}
