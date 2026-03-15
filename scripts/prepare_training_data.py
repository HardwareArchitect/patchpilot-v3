from __future__ import annotations
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import argparse
import json
import yaml
from app.training.schema import training_record

def guess_vuln_type(text: str) -> str:
    t = text.lower()
    if "eval" in t:
        return "eval_usage"
    if "innerhtml" in t:
        return "dangerous_dom_sink"
    if "onclick" in t or "onerror" in t or "onload" in t:
        return "inline_event_handler"
    if "http://" in t:
        return "insecure_transport"
    if "android.permission" in t:
        return "dangerous_permission"
    if "android:exported" in t:
        return "exported_component"
    return "unknown"

def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default="config/hf_sources.yaml")
    args = parser.parse_args()

    cfg = yaml.safe_load(Path(args.config).read_text(encoding="utf-8"))
    raw_dir = Path(cfg["output"]["raw_dir"])
    out_file = Path(cfg["output"]["processed_file"])
    out_file.parent.mkdir(parents=True, exist_ok=True)

    records = [
        training_record("web", "html", "inline_event_handler", '<button onclick="alert(1)">', "<button>"),
        training_record("web", "javascript", "dangerous_dom_sink", "node.innerHTML = userInput", "node.textContent = userInput"),
        training_record("web", "javascript", "eval_usage", "eval(userInput)", "JSON.parse(userInput)"),
        training_record("web", "html", "insecure_transport", 'fetch("http://example.com")', 'fetch("https://example.com")'),
        training_record("apk", "manifest", "dangerous_permission", "android.permission.READ_SMS", "Review necessity and remove if possible"),
        training_record("apk", "manifest", "exported_component", 'android:exported="true"', "Restrict or protect exported component"),
    ]

    for path in raw_dir.glob("*.jsonl"):
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            blob = json.dumps(row, ensure_ascii=False)
            vuln_type = guess_vuln_type(blob)
            if vuln_type == "unknown":
                continue
            records.append(training_record(artifact_type="web" if "android" not in blob.lower() else "apk", language="text", vuln_type=vuln_type, input_text=blob[:1000], target_text=blob[:1000], validated=True, metadata={"source": path.name}))

    with out_file.open("w", encoding="utf-8") as f:
        for row in records:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

    print(f"saved {len(records)} records to {out_file}")

if __name__ == "__main__":
    main()
