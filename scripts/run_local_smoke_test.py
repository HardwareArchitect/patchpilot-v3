from __future__ import annotations
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.orchestrator import run_pipeline

if __name__ == "__main__":
    result = run_pipeline(Path("example_vulnerable.html"), use_ollama=False)
    print("run_id:", result["run_id"])
    print("artifact_type:", result["artifact_type"])
    print("before:", result["before_scan"]["finding_count"])
    print("after:", result["validation"]["after_count"])
    print("verdict:", result["verdict"])
    print("report:", result["report_path"])
