"""Shared finding schema. Every agent and detector produces this shape."""
from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, Field, field_validator

Category = Literal["security", "code_health"]
Severity = Literal["critical", "high", "medium", "low"]
Confidence = Literal["high", "medium", "low"]
FixStatus = Literal["none", "proposed", "verified", "failed", "approved"]


class Finding(BaseModel):
    id: str = ""
    category: Category
    type: str
    title: str
    severity: Severity
    confidence: Confidence
    file: str
    line: int = 0
    evidence: str
    explanation: str = ""
    impact: str = ""
    fix_diff: str = ""
    # internal bookkeeping (not part of the model contract)
    source: Literal["detector", "gemini", "both"] = "detector"
    agent: str = ""
    fix_status: FixStatus = "none"
    fix_note: str = ""
    # path -> new content (None = delete file). Never sent to the UI directly; fix_diff is.
    patch: Optional[dict[str, Optional[str]]] = Field(default=None, exclude=True)
    meta: dict = Field(default_factory=dict)

    @property
    def fp(self) -> str:
        """Stable fingerprint used by the Verifier to check if the finding is gone."""
        return f"{self.type}|{self.file}|{self.meta.get('fp', self.line)}"

    @field_validator("evidence")
    @classmethod
    def evidence_required(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("finding has no evidence (likely hallucination)")
        return v.strip()[:400]

    def key(self) -> str:
        return f"{self.type}|{self.file}|{self.line}"


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
CONFIDENCE_ORDER = {"high": 0, "medium": 1, "low": 2}


def rank(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (SEVERITY_ORDER[f.severity], CONFIDENCE_ORDER[f.confidence], f.file, f.line),
    )
