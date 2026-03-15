from __future__ import annotations
import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, List

class PatchDBAgent:
    def __init__(self, db_path: Path | str = "data/patchpilot.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(str(self.db_path))

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                '''
                CREATE TABLE IF NOT EXISTS patch_memory (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    artifact_type TEXT,
                    rule_id TEXT,
                    vuln_type TEXT,
                    file_path TEXT,
                    input_snippet TEXT,
                    patch_snippet TEXT,
                    guidance TEXT,
                    validated INTEGER,
                    source TEXT,
                    metadata_json TEXT,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                )
                '''
            )
            conn.commit()

    def save_patch_outcome(self, entry: Dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                '''
                INSERT INTO patch_memory (
                    artifact_type, rule_id, vuln_type, file_path,
                    input_snippet, patch_snippet, guidance,
                    validated, source, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''',
                (
                    entry.get("artifact_type"),
                    entry.get("rule_id"),
                    entry.get("vuln_type"),
                    entry.get("file_path"),
                    entry.get("input_snippet"),
                    entry.get("patch_snippet"),
                    entry.get("guidance"),
                    1 if entry.get("validated") else 0,
                    entry.get("source", "patchpilot"),
                    json.dumps(entry.get("metadata", {})),
                ),
            )
            conn.commit()

    def search(self, rule_id: str | None = None, vuln_type: str | None = None, limit: int = 5) -> List[Dict[str, Any]]:
        query = "SELECT artifact_type, rule_id, vuln_type, file_path, input_snippet, patch_snippet, guidance, validated, source, metadata_json FROM patch_memory WHERE 1=1"
        params: list[Any] = []
        if rule_id:
            query += " AND rule_id = ?"
            params.append(rule_id)
        if vuln_type:
            query += " AND vuln_type = ?"
            params.append(vuln_type)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)

        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()

        out = []
        for row in rows:
            out.append(
                {
                    "artifact_type": row[0],
                    "rule_id": row[1],
                    "vuln_type": row[2],
                    "file_path": row[3],
                    "input_snippet": row[4],
                    "patch_snippet": row[5],
                    "guidance": row[6],
                    "validated": bool(row[7]),
                    "source": row[8],
                    "metadata": json.loads(row[9] or "{}"),
                }
            )
        return out

    def count(self) -> int:
        with self._connect() as conn:
            value = conn.execute("SELECT COUNT(*) FROM patch_memory").fetchone()[0]
        return int(value)

    def seed_defaults(self) -> None:
        if self.count() > 0:
            return
        defaults = [
            {
                "artifact_type": "web",
                "rule_id": "PP-WEB-001",
                "vuln_type": "inline_event_handler",
                "file_path": "index.html",
                "input_snippet": '<button onclick="alert(1)">',
                "patch_snippet": "<button>",
                "guidance": "Remove inline event handlers and attach events through script.",
                "validated": True,
            },
            {
                "artifact_type": "web",
                "rule_id": "PP-WEB-002",
                "vuln_type": "dangerous_dom_sink",
                "file_path": "app.js",
                "input_snippet": "node.innerHTML = userInput",
                "patch_snippet": "node.textContent = userInput",
                "guidance": "Prefer textContent over innerHTML where possible.",
                "validated": True,
            },
            {
                "artifact_type": "web",
                "rule_id": "PP-WEB-003",
                "vuln_type": "eval_usage",
                "file_path": "app.js",
                "input_snippet": "eval(userInput)",
                "patch_snippet": "JSON.parse(userInput)",
                "guidance": "Avoid eval and use strict parsing or direct functions.",
                "validated": True,
            },
            {
                "artifact_type": "apk",
                "rule_id": "PP-APK-001",
                "vuln_type": "dangerous_permission",
                "file_path": "AndroidManifest.xml",
                "input_snippet": "android.permission.READ_SMS",
                "patch_snippet": "Review necessity of dangerous permission and remove if possible.",
                "guidance": "Dangerous permissions should be minimized.",
                "validated": True,
            },
            {
                "artifact_type": "apk",
                "rule_id": "PP-APK-002",
                "vuln_type": "exported_component",
                "file_path": "AndroidManifest.xml",
                "input_snippet": 'android:exported="true"',
                "patch_snippet": "Restrict or justify exported components.",
                "guidance": "Exported components should be minimized or protected.",
                "validated": True,
            },
            {
                "artifact_type": "apk",
                "rule_id": "PP-APK-003",
                "vuln_type": "cleartext_traffic",
                "file_path": "AndroidManifest.xml",
                "input_snippet": 'usesCleartextTraffic="true"',
                "patch_snippet": 'usesCleartextTraffic="false"',
                "guidance": "Disable cleartext traffic unless absolutely required.",
                "validated": True,
            },
        ]
        for entry in defaults:
            self.save_patch_outcome(entry)
