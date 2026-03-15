from __future__ import annotations
from typing import Any, Dict, List
import math

class HFRetriever:
    def __init__(self, model_name: str = "sentence-transformers/all-MiniLM-L6-v2") -> None:
        self.model_name = model_name
        self._model = None
        self._vectors: List[List[float]] = []
        self._embedding_mode = False
        self.docs = [
            {"doc_id": "DOC-001", "title": "Avoid inline handlers", "content": "Inline event handlers increase XSS risk. Use addEventListener or delegated events in scripts.", "tags": ["xss", "inline-handler", "html"]},
            {"doc_id": "DOC-002", "title": "Avoid innerHTML for untrusted data", "content": "Prefer textContent or safe templating over innerHTML where untrusted data is involved.", "tags": ["dom-xss", "innerhtml", "javascript"]},
            {"doc_id": "DOC-003", "title": "Avoid eval", "content": "Do not use eval or string execution. Prefer JSON.parse or explicit logic.", "tags": ["eval", "javascript", "code-execution"]},
            {"doc_id": "DOC-004", "title": "Prefer HTTPS", "content": "HTTP resources may be intercepted or modified. Use HTTPS where possible.", "tags": ["transport", "https", "network"]},
            {"doc_id": "DOC-005", "title": "Review dangerous Android permissions", "content": "Dangerous permissions such as SMS, contacts, storage, audio, and camera should be minimized and justified.", "tags": ["apk", "permissions", "android"]},
            {"doc_id": "DOC-006", "title": "Review exported Android components", "content": "Exported components should be minimized or protected with permissions and intent restrictions.", "tags": ["apk", "exported", "android"]},
        ]
        try:
            from sentence_transformers import SentenceTransformer
            self._model = SentenceTransformer(self.model_name)
            self._vectors = [list(v) for v in self._model.encode([self._doc_text(d) for d in self.docs], normalize_embeddings=True)]
            self._embedding_mode = True
        except Exception:
            self._embedding_mode = False

    def _doc_text(self, doc: Dict[str, Any]) -> str:
        return f"{doc['title']} {' '.join(doc.get('tags', []))} {doc['content']}"

    def _cos(self, a: List[float], b: List[float]) -> float:
        if not a or not b or len(a) != len(b):
            return 0.0
        dot = sum(x*y for x, y in zip(a, b))
        na = math.sqrt(sum(x*x for x in a))
        nb = math.sqrt(sum(y*y for y in b))
        if na == 0 or nb == 0:
            return 0.0
        return dot / (na * nb)

    def _lex(self, q: str, doc: Dict[str, Any]) -> float:
        q_terms = set(q.lower().split())
        d_terms = set(self._doc_text(doc).lower().split())
        return len(q_terms & d_terms) / max(1, len(q_terms))

    def search(self, query: str, top_k: int = 3) -> List[Dict[str, Any]]:
        if not query.strip():
            return []
        scored = []
        if self._embedding_mode and self._model is not None:
            qvec = list(self._model.encode([query], normalize_embeddings=True)[0])
            for doc, vec in zip(self.docs, self._vectors):
                scored.append((self._cos(qvec, vec), doc, "hf_embeddings"))
        else:
            for doc in self.docs:
                scored.append((self._lex(query, doc), doc, "lexical"))
        scored.sort(key=lambda x: x[0], reverse=True)
        return [{"doc_id": doc["doc_id"], "title": doc["title"], "content": doc["content"], "tags": doc.get("tags", []), "score": round(float(score), 4), "source": source, "model": self.model_name if source == "hf_embeddings" else "none"} for score, doc, source in scored[:top_k]]
