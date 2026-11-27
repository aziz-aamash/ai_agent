"""Secret detection patterns + redaction. Real secret values never leave this module:
anything sent to Gemini, logged, or returned to the UI passes through `redact_text`."""
from __future__ import annotations

import math
import re
from dataclasses import dataclass

SECRET_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("stripe_key", re.compile(r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{6,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("database_url", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s'\"`:]+:[^\s'\"`@]+@[^\s'\"`]+")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
]

# key = "value" assignments with secret-ish names
ASSIGNMENT = re.compile(
    r"""(?i)\b([A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY)[A-Z0-9_]*)\s*[:=]\s*['"`]([^'"`\s]{8,})['"`]"""
)

PLACEHOLDER_HINTS = ("example", "changeme", "your_", "your-", "xxxx", "<", "${", "process.env", "placeholder", "dummy")


@dataclass
class SecretHit:
    kind: str
    line: int
    start: int
    end: int
    value: str


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {c: s.count(c) for c in set(s)}
    return -sum((n / len(s)) * math.log2(n / len(s)) for n in freq.values())


def find_secrets(text: str) -> list[SecretHit]:
    hits: list[SecretHit] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        taken: list[tuple[int, int]] = []
        for kind, pat in SECRET_PATTERNS:
            for m in pat.finditer(line):
                hits.append(SecretHit(kind, lineno, m.start(), m.end(), m.group(0)))
                taken.append((m.start(), m.end()))
        for m in ASSIGNMENT.finditer(line):
            val = m.group(2)
            s, e = m.start(2), m.end(2)
            if any(a <= s < b for a, b in taken):
                continue
            if any(h in val.lower() for h in PLACEHOLDER_HINTS):
                continue
            if shannon_entropy(val) < 3.0 and len(val) < 16:
                continue
            hits.append(SecretHit(f"hardcoded_{m.group(1).lower()}", lineno, s, e, val))
            taken.append((s, e))
        # config-style lines without quotes: `password: hunter2xyz`, `API_KEY=abc123` (YAML, .env, INI, ...)
        m = UNQUOTED.match(line)
        if m and not any(a <= m.start(2) < b for a, b in taken) and _looks_like_secret_value(m.group(2)):
            hits.append(SecretHit(f"hardcoded_{m.group(1).lower()}", lineno, m.start(2), m.end(2), m.group(2)))
    return hits


# whole line is `NAME: value` / `NAME=value` with an optional trailing comment, nothing else
UNQUOTED = re.compile(
    r"""(?i)^\s*(?:export\s+)?([A-Z0-9_.-]*(?:SECRET|PASSWORD|PASSWD|PWD|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CLIENT_?SECRET)[A-Z0-9_]*)"""
    r"""\s*[:=]\s*([^\s'"`#,;(){}\[\]<>]{8,})\s*(?:#.*)?$"""
)
_IDENTIFIER_PATH = re.compile(r"^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)*$")  # user.token, process.env.X, someVariable


def _looks_like_secret_value(val: str) -> bool:
    """Guards so ordinary code (`token: user.token,`) is not reported as a secret."""
    low = val.lower()
    if any(h in low for h in PLACEHOLDER_HINTS) or val.startswith(("$", "%", "env(", "!")):
        return False
    if low in ("true", "false", "null", "none", "required", "optional"):
        return False
    if _IDENTIFIER_PATH.match(val) and not any(c.isdigit() for c in val):
        return False  # a variable name or property path, not a value
    has_digit, has_alpha = any(c.isdigit() for c in val), any(c.isalpha() for c in val)
    return (has_digit and has_alpha) or len(val) >= 20 or shannon_entropy(val) >= 3.5


def mask(value: str, kind: str) -> str:
    return f"<REDACTED:{kind}>"


def redact_text(text: str) -> str:
    """Replace every detected secret value with a typed placeholder."""
    lines = text.splitlines(keepends=True)
    by_line: dict[int, list[SecretHit]] = {}
    for h in find_secrets(text):
        by_line.setdefault(h.line, []).append(h)
    for lineno, hs in by_line.items():
        line = lines[lineno - 1]
        for h in sorted(hs, key=lambda x: x.start, reverse=True):
            line = line[: h.start] + mask(h.value, h.kind) + line[h.end :]
        lines[lineno - 1] = line
    return "".join(lines)
