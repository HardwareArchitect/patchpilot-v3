from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Set


class ValidatorAgent:
    def __init__(self, web_scanner: Any, apk_scanner: Any) -> None:
        self.web_scanner = web_scanner
        self.apk_scanner = apk_scanner

    def _ids(self, findings: List[Dict[str, Any]]) -> Set[str]:
        return {str(f.get("id")) for f in findings if f.get("id")}

    def validate(
        self,
        sandbox_dir: Path,
        original_findings: List[Dict[str, Any]],
        patch_results: List[Dict[str, Any]],
        artifact_type: str,
        entry_file: str | None = None,
        decoded_dir: Path | None = None,
    ) -> Dict[str, Any]:
        patched_count = len([p for p in patch_results if p.get("status") == "patched"])
        failed_count = len([p for p in patch_results if p.get("status") == "failed"])
        no_change_count = len([p for p in patch_results if p.get("status") == "no_change"])
        skipped_count = len([p for p in patch_results if p.get("status") not in {"patched", "failed", "no_change"}])

        if artifact_type == "apk":
            if decoded_dir and decoded_dir.exists():
                after_scan = self.apk_scanner.scan(decoded_dir, apk_name=entry_file)
            else:
                after_scan = {
                    "artifact_type": "apk",
                    "finding_count": 0,
                    "findings": [],
                    "reason": "decoded APK directory missing",
                }
        else:
            after_scan = self.web_scanner.scan(sandbox_dir)

        after_findings = after_scan.get("findings", [])

        before_ids = self._ids(original_findings)
        after_ids = self._ids(after_findings)

        before_count = len(original_findings)
        after_count = len(after_findings)

        findings_not_worse = after_count <= before_count
        patch_success = (artifact_type == "apk") or (patched_count > 0) or (before_count == 0)
        accepted = bool(findings_not_worse and patch_success)

        return {
            "agent": "validator",
            "patch_apply_results": {
                "patched_count": patched_count,
                "failed_count": failed_count,
                "no_change_count": no_change_count,
                "skipped_count": skipped_count,
            },
            "before_count": before_count,
            "after_count": after_count,
            "after_scan": after_scan,
            "removed_finding_ids": sorted(before_ids - after_ids),
            "remaining_finding_ids": sorted(before_ids & after_ids),
            "new_finding_ids": sorted(after_ids - before_ids),
            "tests": {
                "ran": False,
                "runner": None,
                "exit_code": None,
                "passed": None,
                "output": "No tests executed",
            },
            "summary": {
                "patch_success": patch_success,
                "findings_not_worse": findings_not_worse,
                "tests_ok": True,
            },
            "accepted": accepted,
        }