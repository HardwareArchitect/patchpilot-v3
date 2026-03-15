from __future__ import annotations

import json
import shutil
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.agents.apk_decoder import APKDecoderAgent
from app.agents.classifier_agent import ClassifierAgent
from app.agents.deterministic_html_patcher import DeterministicHTMLPatcher
from app.agents.exploit_agent import SafeExploitVerificationAgent
from app.agents.hf_retriever import HFRetriever
from app.agents.intake import IntakeAgent
from app.agents.llm_patcher_ollama import OllamaPatcher
from app.agents.normalizer import NormalizerAgent
from app.agents.patch_db import PatchDBAgent
from app.agents.patch_strategy_v3 import PatchStrategyAgentV3
from app.agents.provenance import ProvenanceTracker
from app.agents.retriever import RetrieverAgent
from app.agents.scanner_apk import APKScannerAgent
from app.agents.scanner_web import WebScannerAgent
from app.agents.validator import ValidatorAgent
from app.reports.report_html import build_html_report


class Orchestrator:
    def __init__(
        self,
        run_dir: Path,
        use_ollama: bool = False,
        ollama_model: str = "phi3:mini",
    ) -> None:
        self.run_dir = run_dir
        self.use_ollama = use_ollama

        self.intake = IntakeAgent()
        self.web_scanner = WebScannerAgent()
        self.apk_decoder = APKDecoderAgent()
        self.apk_scanner = APKScannerAgent()
        self.normalizer = NormalizerAgent()
        self.classifier = ClassifierAgent()

        self.patch_db = PatchDBAgent()
        self.patch_db.seed_defaults()

        self.hf = HFRetriever()
        self.retriever = RetrieverAgent(self.hf, self.patch_db)
        self.strategy = PatchStrategyAgentV3()
        self.provenance = ProvenanceTracker()
        self.det_patcher = DeterministicHTMLPatcher(self.provenance)
        self.ollama_patcher = OllamaPatcher(model=ollama_model)
        self.validator = ValidatorAgent(self.web_scanner, self.apk_scanner)
        self.exploit = SafeExploitVerificationAgent()

    def run(self, upload_path: Path) -> Dict[str, Any]:
        self.run_dir.mkdir(parents=True, exist_ok=True)

        workspace = self.intake.prepare(upload_path, self.run_dir)
        sandbox_dir = Path(workspace["sandbox_dir"])
        artifact_type = workspace["artifact_type"]
        entry_file = workspace.get("entry_file")

        apk_decode_result: Dict[str, Any] | None = None
        decoded_dir: Path | None = None

        if artifact_type == "apk":
            target_apk = sandbox_dir / entry_file if entry_file else None
            if target_apk is None or not target_apk.exists():
                before_scan = {
                    "agent": "apk_scanner",
                    "artifact_type": "apk",
                    "finding_count": 0,
                    "findings": [],
                    "reason": "APK file not found in sandbox",
                }
            else:
                decoded_dir = self.run_dir / "decoded_apk"
                apk_decode_result = self.apk_decoder.decode(target_apk, decoded_dir)

                if apk_decode_result.get("ok") and decoded_dir.exists():
                    before_scan = self.apk_scanner.scan(decoded_dir, apk_name=entry_file)
                else:
                    before_scan = {
                        "agent": "apk_scanner",
                        "artifact_type": "apk",
                        "finding_count": 0,
                        "findings": [],
                        "reason": apk_decode_result.get("reason", "decode failed"),
                    }
        else:
            before_scan = self.web_scanner.scan(sandbox_dir)

        normalized = self.normalizer.normalize(before_scan)
        classified = self.classifier.enrich(normalized)
        enriched = self.retriever.enrich(classified)
        decisions = self.strategy.decide(enriched, use_ollama=self.use_ollama)

        patch_results: List[Dict[str, Any]] = []

        if artifact_type == "web":
            for finding in enriched.get("findings", []):
                action = decisions.get(finding["id"], "deterministic")

                if action == "deterministic":
                    result = self.det_patcher.patch(sandbox_dir, finding)
                elif action == "ollama" and self.use_ollama:
                    result = self.ollama_patcher.patch(sandbox_dir, finding)
                else:
                    result = {
                        "agent": "patch_router",
                        "status": "skipped",
                        "reason": f"strategy '{action}' disabled or unsupported",
                        "finding_id": finding.get("id"),
                        "file_path": finding.get("file_path"),
                        "rule_id": finding.get("rule_id"),
                    }

                patch_results.append(result)

        validation = self.validator.validate(
            sandbox_dir=sandbox_dir,
            original_findings=enriched.get("findings", []),
            patch_results=patch_results,
            artifact_type=artifact_type,
            entry_file=entry_file,
            decoded_dir=decoded_dir,
        )

        exploit_verification = self.exploit.verify(
            sandbox_dir=sandbox_dir,
            findings_after=validation.get("after_scan", {}).get("findings", []),
            artifact_type=artifact_type,
        )

        verdict = (
            "ACCEPT"
            if validation.get("accepted", False) and exploit_verification.get("safe", False)
            else "REJECT"
        )

        if artifact_type == "web":
            findings_by_id = {f["id"]: f for f in enriched.get("findings", [])}

            for patch_result in patch_results:
                if patch_result.get("status") == "patched":
                    finding = findings_by_id.get(patch_result.get("finding_id"), {})
                    self.patch_db.save_patch_outcome(
                        {
                            "artifact_type": finding.get("artifact_type", "web"),
                            "rule_id": finding.get("rule_id"),
                            "vuln_type": finding.get("vuln_type"),
                            "file_path": finding.get("file_path"),
                            "input_snippet": finding.get("evidence", {}).get("matched_text", ""),
                            "patch_snippet": patch_result.get("patch_proof", {}).get("after_snippet", "")[:400],
                            "guidance": finding.get("guidance_summary", ""),
                            "validated": verdict == "ACCEPT",
                            "metadata": {"run_id": self.run_dir.name},
                        }
                    )

        payload: Dict[str, Any] = {
            "run_id": self.run_dir.name,
            "artifact_type": artifact_type,
            "workspace": workspace,
            "apk_decode_result": apk_decode_result,
            "before_scan": before_scan,
            "normalized": normalized,
            "classified": classified,
            "enriched": enriched,
            "patch_results": patch_results,
            "validation": validation,
            "exploit_verification": exploit_verification,
            "patch_db_entries": self.patch_db.count(),
            "verdict": verdict,
        }

        report_html = build_html_report(payload)
        report_path = self.run_dir / "report.html"
        report_path.write_text(report_html, encoding="utf-8")
        payload["report_path"] = str(report_path)

        if artifact_type == "web" and workspace.get("mode") == "single_file":
            entry = sandbox_dir / workspace["entry_file"]
            if entry.exists():
                patched_file = self.run_dir / f"patched_{workspace['entry_file']}"
                shutil.copy2(entry, patched_file)
                payload["patched_file"] = str(patched_file)

        patched_bundle_dir = self.run_dir / "patched_bundle"
        if artifact_type == "web":
            shutil.copytree(sandbox_dir, patched_bundle_dir, dirs_exist_ok=True)
            archive_path = shutil.make_archive(str(self.run_dir / "patched_bundle"), "zip", patched_bundle_dir)
            payload["patched_bundle_zip"] = archive_path

        result_json = self.run_dir / "result.json"
        result_json.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
        payload["result_path"] = str(result_json)

        return payload


def run_pipeline(
    upload_path: Path,
    run_dir: Optional[Path] = None,
    use_ollama: bool = False,
    ollama_model: str = "phi3:mini",
) -> Dict[str, Any]:
    if run_dir is None:
        run_dir = Path("runs") / uuid.uuid4().hex[:12]

    orchestrator = Orchestrator(
        run_dir=run_dir,
        use_ollama=use_ollama,
        ollama_model=ollama_model,
    )
    return orchestrator.run(upload_path)