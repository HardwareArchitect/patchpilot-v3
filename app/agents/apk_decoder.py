from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any, Dict


class APKDecoderAgent:
    """
    Decodes APK files using apktool so PatchPilot can scan readable
    AndroidManifest.xml, resources, and smali files.

    Windows-safe version:
    - uses a fixed apktool.bat path
    - does NOT depend on PATH
    - does NOT use shutil.which()
    """

    def __init__(
        self,
        apktool_cmd: str = r"C:\apktool\apktool.bat",
        timeout: int = 180,
    ) -> None:
        self.apktool_cmd = apktool_cmd
        self.timeout = timeout

    def decode(self, apk_path: Path, output_dir: Path) -> Dict[str, Any]:
        apktool_path = Path(self.apktool_cmd)

        if not apktool_path.exists():
            return {
                "agent": "apk_decoder",
                "ok": False,
                "reason": f"apktool path does not exist: {apktool_path}",
                "decoded_dir": None,
                "stdout": "",
                "stderr": "",
            }

        if not apk_path.exists():
            return {
                "agent": "apk_decoder",
                "ok": False,
                "reason": f"apk file not found: {apk_path}",
                "decoded_dir": None,
                "stdout": "",
                "stderr": "",
            }

        output_dir.parent.mkdir(parents=True, exist_ok=True)

        cmd = [
            str(apktool_path),
            "d",
            str(apk_path),
            "-o",
            str(output_dir),
            "-f",
        ]

        try:
            proc = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=self.timeout,
                shell=True,  # important on Windows for .bat
            )

            ok = proc.returncode == 0 and output_dir.exists()

            return {
                "agent": "apk_decoder",
                "ok": ok,
                "reason": None if ok else f"apktool failed with exit code {proc.returncode}",
                "decoded_dir": str(output_dir) if ok else None,
                "stdout": proc.stdout[-4000:],
                "stderr": proc.stderr[-4000:],
            }

        except subprocess.TimeoutExpired as exc:
            return {
                "agent": "apk_decoder",
                "ok": False,
                "reason": "apktool decode timed out",
                "decoded_dir": None,
                "stdout": (exc.stdout or "")[-4000:] if exc.stdout else "",
                "stderr": (exc.stderr or "")[-4000:] if exc.stderr else "",
            }
        except Exception as exc:
            return {
                "agent": "apk_decoder",
                "ok": False,
                "reason": f"unexpected decode error: {exc}",
                "decoded_dir": None,
                "stdout": "",
                "stderr": "",
            }