from __future__ import annotations
import hashlib

class ProvenanceTracker:
    def prompt_hash(self, text: str) -> str:
        return hashlib.sha256(text.encode("utf-8")).hexdigest()
