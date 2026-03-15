from __future__ import annotations
from typing import Any, Dict, List

class NormalizerAgent:
    def normalize(self, scan_result: Dict[str, Any]) -> Dict[str, Any]:
        raw_findings: List[Dict[str, Any]] = scan_result.get("findings", [])
        out = []
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for finding in raw_findings:
            sev = str(finding.get("severity", "low")).lower()
            if sev not in severity_counts:
                sev = "low"
            severity_counts[sev] += 1
            out.append(
                {
                    "id": finding.get("id"),
                    "artifact_type": finding.get("artifact_type", scan_result.get("artifact_type", "web")),
                    "rule_id": finding.get("rule_id"),
                    "title": finding.get("title"),
                    "severity": sev,
                    "description": finding.get("description", ""),
                    "fix_hint": finding.get("fix_hint", ""),
                    "vuln_type": finding.get("vuln_type", "unknown"),
                    "file_path": finding.get("file_path", ""),
                    "line": finding.get("line"),
                    "evidence": {
                        "matched_text": finding.get("matched_text", ""),
                        "context": finding.get("context", ""),
                    },
                    "raw": finding,
                }
            )
        return {
            "agent": "normalizer",
            "artifact_type": scan_result.get("artifact_type", "web"),
            "finding_count": len(out),
            "severity_counts": severity_counts,
            "findings": out,
        }
