from __future__ import annotations
from pathlib import Path
from typing import Any, Dict
import joblib

class VulnerabilityClassifier:
    def __init__(self, model_dir: str | Path = "models/vuln_classifier") -> None:
        self.model_dir = Path(model_dir)
        self.vectorizer = None
        self.model = None
        self.available = False
        self._load()

    def _load(self) -> None:
        vec = self.model_dir / "vectorizer.joblib"
        clf = self.model_dir / "classifier.joblib"
        if vec.exists() and clf.exists():
            self.vectorizer = joblib.load(vec)
            self.model = joblib.load(clf)
            self.available = True

    def predict(self, text: str) -> Dict[str, Any]:
        if not self.available or not text.strip():
            return {"label": None, "confidence": 0.0, "available": False}
        x = self.vectorizer.transform([text])
        label = self.model.predict(x)[0]
        confidence = 0.0
        if hasattr(self.model, "predict_proba"):
            probs = self.model.predict_proba(x)[0]
            confidence = float(max(probs))
        return {"label": str(label), "confidence": round(confidence, 4), "available": True}
