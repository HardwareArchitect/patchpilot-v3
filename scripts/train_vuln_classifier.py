from __future__ import annotations
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import argparse
import json
import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", default="data/processed/patchpilot_train.jsonl")
    parser.add_argument("--output-dir", default="models/vuln_classifier")
    args = parser.parse_args()

    path = Path(args.input)
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    texts = [f"{r['artifact_type']} {r['language']} {r['input']}" for r in rows]
    labels = [r["vuln_type"] for r in rows]

    vectorizer = TfidfVectorizer(ngram_range=(1, 2), max_features=5000)
    X = vectorizer.fit_transform(texts)

    clf = LogisticRegression(max_iter=200, multi_class="auto")
    clf.fit(X, labels)

    out = Path(args.output_dir)
    out.mkdir(parents=True, exist_ok=True)
    joblib.dump(vectorizer, out / "vectorizer.joblib")
    joblib.dump(clf, out / "classifier.joblib")
    print(f"saved model to {out}")

if __name__ == "__main__":
    main()
