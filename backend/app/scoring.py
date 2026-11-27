"""score = max(0, 100 - (25C + 10H + 4M + 1L)) per group, over open findings."""
from .schema import Finding

WEIGHTS = {"critical": 25, "high": 10, "medium": 4, "low": 1}


def score(findings: list[Finding], category: str) -> int:
    penalty = sum(WEIGHTS[f.severity] for f in findings if f.category == category)
    return max(0, 100 - penalty)


def scores(findings: list[Finding]) -> dict:
    counts = {c: {s: 0 for s in WEIGHTS} for c in ("security", "code_health")}
    for f in findings:
        counts[f.category][f.severity] += 1
    return {
        "security": score(findings, "security"),
        "code_health": score(findings, "code_health"),
        "counts": counts,
    }
