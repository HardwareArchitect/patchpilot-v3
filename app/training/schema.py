from __future__ import annotations
from typing import Any, Dict

def training_record(
    artifact_type: str,
    language: str,
    vuln_type: str,
    input_text: str,
    target_text: str,
    validated: bool = True,
    metadata: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    return {
        "artifact_type": artifact_type,
        "language": language,
        "vuln_type": vuln_type,
        "input": input_text,
        "target": target_text,
        "validated": validated,
        "metadata": metadata or {},
    }
