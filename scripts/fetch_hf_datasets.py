from __future__ import annotations
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import argparse
import json
import yaml
from datasets import load_dataset

def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default="config/hf_sources.yaml")
    args = parser.parse_args()

    cfg = yaml.safe_load(Path(args.config).read_text(encoding="utf-8"))
    raw_dir = Path(cfg["output"]["raw_dir"])
    raw_dir.mkdir(parents=True, exist_ok=True)

    for item in cfg.get("datasets", []):
        name = item["name"]
        subset = item.get("subset")
        split = item.get("split", "train")
        ds = load_dataset(name, subset, split=split) if subset else load_dataset(name, split=split)
        out_path = raw_dir / f"{name.replace('/', '__')}.jsonl"
        with out_path.open("w", encoding="utf-8") as f:
            for row in ds:
                f.write(json.dumps(dict(row), ensure_ascii=False) + "\n")
        print(f"saved {out_path}")

if __name__ == "__main__":
    main()
