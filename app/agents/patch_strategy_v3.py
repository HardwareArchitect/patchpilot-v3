from __future__ import annotations
from typing import Any, Dict, List

class PatchStrategyAgentV3:
    deterministic_rules = {"PP-WEB-001", "PP-WEB-002", "PP-WEB-004", "PP-WEB-005"}
    ollama_rules = {"PP-WEB-003"}

    def decide(self, enriched: Dict[str, Any], use_ollama: bool = False) -> Dict[str, str]:
        findings: List[Dict[str, Any]] = enriched.get("findings", [])
        decisions: Dict[str, str] = {}
        for finding in findings:
            rid = finding.get("rule_id")
            artifact_type = finding.get("artifact_type", "web")
            label = finding.get("classification", {}).get("label")
            confidence = float(finding.get("classification", {}).get("confidence", 0.0) or 0.0)
            if artifact_type == "apk":
                decisions[finding["id"]] = "report_only"
            elif rid in self.deterministic_rules:
                decisions[finding["id"]] = "deterministic"
            elif rid in self.ollama_rules and use_ollama:
                decisions[finding["id"]] = "ollama"
            elif label == "eval_usage" and confidence >= 0.6 and use_ollama:
                decisions[finding["id"]] = "ollama"
            else:
                decisions[finding["id"]] = "deterministic"
        return decisions
