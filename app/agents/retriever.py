from __future__ import annotations
from typing import Any, Dict
from app.agents.hf_retriever import HFRetriever
from app.agents.patch_db import PatchDBAgent

class RetrieverAgent:
    def __init__(self, hf_retriever: HFRetriever, patch_db: PatchDBAgent) -> None:
        self.hf = hf_retriever
        self.patch_db = patch_db

    def _query(self, finding: Dict[str, Any]) -> str:
        evidence = finding.get("evidence", {})
        parts = [
            finding.get("artifact_type", ""),
            finding.get("rule_id", ""),
            finding.get("vuln_type", ""),
            finding.get("title", ""),
            finding.get("description", ""),
            finding.get("fix_hint", ""),
            evidence.get("matched_text", ""),
            evidence.get("context", ""),
        ]
        return " ".join([p for p in parts if p]).strip()

    def enrich(self, classified: Dict[str, Any]) -> Dict[str, Any]:
        findings = classified.get("findings", [])
        enriched = []
        for finding in findings:
            query = self._query(finding)
            guidance = self.hf.search(query, top_k=3)
            memory = self.patch_db.search(rule_id=finding.get("rule_id"), vuln_type=finding.get("vuln_type"), limit=3)
            item = dict(finding)
            item["retrieval"] = {"query": query, "guidance": guidance, "memory": memory}
            item["guidance_summary"] = guidance[0]["content"] if guidance else ""
            item["memory_summary"] = memory[0]["patch_snippet"] if memory else ""
            enriched.append(item)
        out = dict(classified)
        out["findings"] = enriched
        out["retriever"] = {"hf_enabled": self.hf._embedding_mode, "patch_db_entries": self.patch_db.count()}
        return out
