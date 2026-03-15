from __future__ import annotations
import shutil
import zipfile
from pathlib import Path
from typing import Dict

class IntakeAgent:
    def prepare(self, upload_path: Path, run_dir: Path) -> Dict[str, str]:
        sandbox_dir = run_dir / "sandbox"
        original_dir = run_dir / "original"
        sandbox_dir.mkdir(parents=True, exist_ok=True)
        original_dir.mkdir(parents=True, exist_ok=True)

        suffix = upload_path.suffix.lower()

        if suffix == ".zip":
            original_zip = original_dir / upload_path.name
            shutil.copy2(upload_path, original_zip)
            extract_dir = original_dir / "extracted"
            extract_dir.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(original_zip, "r") as zf:
                zf.extractall(extract_dir)
            shutil.copytree(extract_dir, sandbox_dir, dirs_exist_ok=True)
            return {
                "artifact_type": "web",
                "mode": "zip",
                "sandbox_dir": str(sandbox_dir),
                "original_path": str(original_zip),
            }

        if suffix == ".apk":
            copied = original_dir / upload_path.name
            shutil.copy2(upload_path, copied)
            shutil.copy2(upload_path, sandbox_dir / upload_path.name)
            return {
                "artifact_type": "apk",
                "mode": "apk",
                "sandbox_dir": str(sandbox_dir),
                "original_path": str(copied),
                "entry_file": upload_path.name,
            }

        copied = original_dir / upload_path.name
        shutil.copy2(upload_path, copied)
        shutil.copy2(upload_path, sandbox_dir / upload_path.name)
        return {
            "artifact_type": "web",
            "mode": "single_file",
            "sandbox_dir": str(sandbox_dir),
            "original_path": str(copied),
            "entry_file": upload_path.name,
        }
