from __future__ import annotations
from typing import Any, Dict, List
from app.training.classifier import VulnerabilityClassifier

class ClassifierAgent:
    def __init__(self, model_dir: str = "models/vuln_classifier") -> None:
        self.classifier = VulnerabilityClassifier(model_dir)

    def enrich(self, normalized: Dict[str, Any]) -> Dict[str, Any]:
        findings: List[Dict[str, Any]] = normalized.get("findings", [])
        enriched = []
        for finding in findings:
            text = " ".join(
                [
                    finding.get("rule_id", ""),
                    finding.get("title", ""),
                    finding.get("description", ""),
                    finding.get("fix_hint", ""),
                    finding.get("evidence", {}).get("matched_text", ""),
                    finding.get("evidence", {}).get("context", ""),
                ]
            ).strip()
            prediction = self.classifier.predict(text)
            item = dict(finding)
            item["classification"] = prediction
            enriched.append(item)
        out = dict(normalized)
        out["findings"] = enriched
        out["classifier"] = {"enabled": self.classifier.available}
        return out
