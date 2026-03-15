from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any, Dict, List


class APKScannerAgent:
    """
    Stronger APK static scanner for decoded APK directories.

    Expected input:
        decoded_dir produced by apktool

    Scans:
    - AndroidManifest.xml
    - smali files
    - xml/json/txt/html/js/config-like files
    """

    DANGEROUS_PERMS = {
        "android.permission.READ_SMS",
        "android.permission.SEND_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.READ_CONTACTS",
        "android.permission.WRITE_CONTACTS",
        "android.permission.RECORD_AUDIO",
        "android.permission.CAMERA",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_COARSE_LOCATION",
        "android.permission.READ_EXTERNAL_STORAGE",
        "android.permission.WRITE_EXTERNAL_STORAGE",
        "android.permission.READ_PHONE_STATE",
        "android.permission.READ_CALL_LOG",
        "android.permission.WRITE_CALL_LOG",
    }

    TEXT_SUFFIXES = {
        ".xml",
        ".txt",
        ".json",
        ".html",
        ".js",
        ".smali",
        ".properties",
        ".yml",
        ".yaml",
        ".cfg",
        ".conf",
    }

    def _id(self, rule_id: str, text: str, idx: int) -> str:
        return hashlib.sha1(f"{rule_id}|{text}|{idx}".encode("utf-8")).hexdigest()[:12]

    def _read_text(self, path: Path) -> str:
        try:
            return path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            return ""

    def _make_finding(
        self,
        apk_name: str,
        file_path: str,
        rule_id: str,
        title: str,
        severity: str,
        description: str,
        fix_hint: str,
        vuln_type: str,
        matched_text: str,
        context: str,
        idx: int,
    ) -> Dict[str, Any]:
        return {
            "id": self._id(rule_id, f"{file_path}|{matched_text}", idx),
            "artifact_type": "apk",
            "rule_id": rule_id,
            "title": title,
            "severity": severity,
            "description": description,
            "fix_hint": fix_hint,
            "vuln_type": vuln_type,
            "file_path": file_path,
            "line": None,
            "matched_text": matched_text[:300],
            "context": context[:700],
            "agent": "apk_scanner",
            "apk_name": apk_name,
        }

    def _permission_findings(
        self,
        apk_name: str,
        rel_path: str,
        text: str,
        start_idx: int,
    ) -> List[Dict[str, Any]]:
        findings = []
        idx = start_idx

        for perm in sorted(self.DANGEROUS_PERMS):
            if perm in text:
                idx += 1
                findings.append(
                    self._make_finding(
                        apk_name=apk_name,
                        file_path=rel_path,
                        rule_id="PP-APK-001",
                        title="Dangerous permission detected",
                        severity="high",
                        description="Application requests a dangerous Android permission.",
                        fix_hint="Remove unnecessary dangerous permissions or justify them clearly.",
                        vuln_type="dangerous_permission",
                        matched_text=perm,
                        context=perm,
                        idx=idx,
                    )
                )

        return findings

    def _manifest_token_findings(
        self,
        apk_name: str,
        rel_path: str,
        text: str,
        start_idx: int,
    ) -> List[Dict[str, Any]]:
        findings = []
        idx = start_idx

        checks = [
            (
                'android:debuggable="true"',
                "PP-APK-002",
                "Debuggable build enabled",
                "high",
                "Application is debuggable.",
                "Disable android:debuggable for production builds.",
                "debuggable_build",
            ),
            (
                'android:allowBackup="true"',
                "PP-APK-003",
                "Android backup enabled",
                "medium",
                "Application backup is enabled and may expose app data.",
                "Disable backup if sensitive data is present.",
                "backup_enabled",
            ),
            (
                'usesCleartextTraffic="true"',
                "PP-APK-004",
                "Cleartext traffic enabled",
                "medium",
                "Application allows cleartext traffic.",
                "Disable cleartext traffic unless absolutely required.",
                "cleartext_traffic",
            ),
        ]

        for token, rule_id, title, severity, desc, hint, vuln_type in checks:
            if token in text:
                idx += 1
                findings.append(
                    self._make_finding(
                        apk_name=apk_name,
                        file_path=rel_path,
                        rule_id=rule_id,
                        title=title,
                        severity=severity,
                        description=desc,
                        fix_hint=hint,
                        vuln_type=vuln_type,
                        matched_text=token,
                        context=token,
                        idx=idx,
                    )
                )

        return findings

    def _exported_component_findings(
        self,
        apk_name: str,
        rel_path: str,
        text: str,
        start_idx: int,
    ) -> List[Dict[str, Any]]:
        findings = []
        idx = start_idx

        component_patterns = [
            ("activity", "PP-APK-007", "exported_activity"),
            ("service", "PP-APK-008", "exported_service"),
            ("receiver", "PP-APK-009", "exported_receiver"),
            ("provider", "PP-APK-010", "exported_provider"),
        ]

        for component, rule_id, vuln_type in component_patterns:
            pattern = re.compile(
                rf"<{component}[^>]*android:exported\s*=\s*['\"]true['\"][^>]*>",
                re.IGNORECASE,
            )
            for match in pattern.finditer(text):
                idx += 1
                snippet = match.group(0)
                findings.append(
                    self._make_finding(
                        apk_name=apk_name,
                        file_path=rel_path,
                        rule_id=rule_id,
                        title=f"Exported {component} detected",
                        severity="medium",
                        description=f"An exported Android {component} may be externally reachable.",
                        fix_hint=f"Restrict exported {component}s or protect them with permissions.",
                        vuln_type=vuln_type,
                        matched_text=snippet,
                        context=snippet,
                        idx=idx,
                    )
                )

        return findings

    def _weak_provider_findings(
        self,
        apk_name: str,
        rel_path: str,
        text: str,
        start_idx: int,
    ) -> List[Dict[str, Any]]:
        findings = []
        idx = start_idx

        provider_pattern = re.compile(
            r"<provider[^>]*android:exported\s*=\s*['\"]true['\"][^>]*>",
            re.IGNORECASE,
        )

        for match in provider_pattern.finditer(text):
            snippet = match.group(0)
            if (
                "android:permission=" not in snippet
                and "android:readPermission=" not in snippet
                and "android:writePermission=" not in snippet
            ):
                idx += 1
                findings.append(
                    self._make_finding(
                        apk_name=apk_name,
                        file_path=rel_path,
                        rule_id="PP-APK-011",
                        title="Exported provider without obvious permission protection",
                        severity="high",
                        description="An exported content provider appears to lack permission protection.",
                        fix_hint="Protect exported providers with permissions or disable export.",
                        vuln_type="weak_exported_provider",
                        matched_text=snippet,
                        context=snippet,
                        idx=idx,
                    )
                )

        return findings

    def _hardcoded_secret_findings(
        self,
        apk_name: str,
        rel_path: str,
        text: str,
        start_idx: int,
    ) -> List[Dict[str, Any]]:
        findings = []
        idx = start_idx

        secret_patterns = [
            re.compile(
                r"""(?ix)
                \b(api[_-]?key|secret|token|client[_-]?secret|access[_-]?token|auth[_-]?token)
                \b
                \s*[:=]\s*
                ["']([A-Za-z0-9_\-\.\/+=]{12,})["']
                """
            ),
            re.compile(r"""(?ix)\b(AKIA[0-9A-Z]{16})\b"""),
            re.compile(r"""(?ix)\b(sk_live_[A-Za-z0-9]{16,}|sk_test_[A-Za-z0-9]{16,})\b"""),
            re.compile(r"""(?ix)\bAIza[0-9A-Za-z\-_]{20,}\b"""),
        ]

        ignore_substrings = [
            "Landroid",
            "Ljava",
            "Lkotlin",
            "androidx",
            ".smali",
            "http://schemas.android.com",
        ]

        for pattern in secret_patterns:
            for match in pattern.finditer(text):
                snippet = match.group(0)

                if any(bad.lower() in snippet.lower() for bad in ignore_substrings):
                    continue

                idx += 1
                findings.append(
                    self._make_finding(
                        apk_name=apk_name,
                        file_path=rel_path,
                        rule_id="PP-APK-012",
                        title="Potential hardcoded secret detected",
                        severity="high",
                        description="Potential secret material found in decoded APK content.",
                        fix_hint="Remove hardcoded secrets and rotate exposed values.",
                        vuln_type="hardcoded_secret",
                        matched_text=snippet,
                        context=snippet,
                        idx=idx,
                    )
                )

        return findings

    def _webview_findings(
        self,
        apk_name: str,
        rel_path: str,
        text: str,
        start_idx: int,
    ) -> List[Dict[str, Any]]:
        findings = []
        idx = start_idx

        checks = [
            (
                "setJavaScriptEnabled(true)",
                "PP-APK-005",
                "WebView JavaScript enabled",
                "medium",
                "WebView JavaScript execution is enabled.",
                "Review WebView trust boundaries and hardening settings.",
                "webview_js_enabled",
            ),
            (
                "addJavascriptInterface(",
                "PP-APK-006",
                "WebView JavaScript interface found",
                "high",
                "A JavaScript interface is exposed to WebView content.",
                "Review exposed interfaces and restrict untrusted content.",
                "webview_js_interface",
            ),
        ]

        for token, rule_id, title, severity, desc, hint, vuln_type in checks:
            if token in text:
                idx += 1
                findings.append(
                    self._make_finding(
                        apk_name=apk_name,
                        file_path=rel_path,
                        rule_id=rule_id,
                        title=title,
                        severity=severity,
                        description=desc,
                        fix_hint=hint,
                        vuln_type=vuln_type,
                        matched_text=token,
                        context=token,
                        idx=idx,
                    )
                )

        return findings

    def _collect_findings_from_text(
        self,
        apk_name: str,
        rel_path: str,
        text: str,
        start_idx: int,
    ) -> List[Dict[str, Any]]:
        findings = []
        idx = start_idx

        groups = [
            self._permission_findings(apk_name, rel_path, text, idx),
        ]
        idx += len(groups[-1])

        groups.append(self._manifest_token_findings(apk_name, rel_path, text, idx))
        idx += len(groups[-1])

        groups.append(self._exported_component_findings(apk_name, rel_path, text, idx))
        idx += len(groups[-1])

        groups.append(self._weak_provider_findings(apk_name, rel_path, text, idx))
        idx += len(groups[-1])

        groups.append(self._hardcoded_secret_findings(apk_name, rel_path, text, idx))
        idx += len(groups[-1])

        groups.append(self._webview_findings(apk_name, rel_path, text, idx))

        for group in groups:
            findings.extend(group)

        return findings

    def scan(self, decoded_dir: Path, apk_name: str | None = None) -> Dict[str, Any]:
        apk_name = apk_name or decoded_dir.name
        findings: List[Dict[str, Any]] = []
        scanned_files = 0
        idx = 0

        for path in decoded_dir.rglob("*"):
            if not path.is_file():
                continue

            should_scan = (
                path.suffix.lower() in self.TEXT_SUFFIXES
                or path.name == "AndroidManifest.xml"
            )
            if not should_scan:
                continue

            scanned_files += 1
            text = self._read_text(path)
            if not text.strip():
                continue

            rel_path = str(path.relative_to(decoded_dir))
            blob_findings = self._collect_findings_from_text(apk_name, rel_path, text, idx)
            idx += len(blob_findings)
            findings.extend(blob_findings)

        seen = set()
        deduped: List[Dict[str, Any]] = []
        for finding in findings:
            fid = finding["id"]
            if fid in seen:
                continue
            seen.add(fid)
            deduped.append(finding)

        return {
            "agent": "apk_scanner",
            "artifact_type": "apk",
            "finding_count": len(deduped),
            "scanned_files": scanned_files,
            "findings": deduped,
        }