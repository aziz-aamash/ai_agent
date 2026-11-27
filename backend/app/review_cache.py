"""Remembers Gemini's review per *file version*, so the same code always gets the same result.

- verdicts:  (agent, candidate fingerprint, file content hash, language) -> Gemini's verdict
- files:     (agent, path, file content hash, language) -> model-only findings Gemini reported in that file

Unchanged code is never re-reviewed: results stay stable between scans and rescans are faster.
Only hashes, verdicts and (already redacted) evidence are stored, never file contents or secrets."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
from pathlib import Path

log = logging.getLogger("repoguard")
PATH = Path(os.getenv("CACHE_DIR", Path(__file__).resolve().parent.parent / "cache")) / "review_cache.json"
MAX_ENTRIES = 20_000
_lock = threading.Lock()
_data: dict | None = None


def file_hash(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()[:16]


def _load() -> dict:
    global _data
    if _data is None:
        try:
            _data = json.loads(PATH.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            _data = {}
        _data.setdefault("verdicts", {})
        _data.setdefault("files", {})
    return _data


def _save():
    d = _load()
    for k in ("verdicts", "files"):  # keep the cache bounded: drop the oldest entries
        if len(d[k]) > MAX_ENTRIES:
            d[k] = dict(list(d[k].items())[-MAX_ENTRIES:])
    try:
        PATH.parent.mkdir(parents=True, exist_ok=True)
        tmp = PATH.with_suffix(".tmp")
        tmp.write_text(json.dumps(d), encoding="utf-8")
        tmp.replace(PATH)
    except OSError:
        log.warning("could not write review cache")


def verdict_key(agent: str, fp: str, fhash: str, language: str) -> str:
    return hashlib.sha1(f"{agent}|{fp}|{fhash}|{language}".encode()).hexdigest()


def file_key(agent: str, path: str, fhash: str, language: str) -> str:
    return f"{agent}|{path}|{fhash}|{language}"


def get_verdict(key: str) -> dict | None:
    with _lock:
        return _load()["verdicts"].get(key)


def get_file(key: str) -> list | None:
    with _lock:
        return _load()["files"].get(key)


def store(verdicts: dict[str, dict], files: dict[str, list]):
    if not verdicts and not files:
        return
    with _lock:
        d = _load()
        d["verdicts"].update(verdicts)
        d["files"].update(files)
        _save()


def mark_rotated(fp: str, note: str = ""):
    """A human confirmed this leaked key was rotated (replaced), so its copy in git history is harmless."""
    with _lock:
        _load().setdefault("rotated", {})[fp] = note
        _save()


def rotated() -> set[str]:
    with _lock:
        return set(_load().get("rotated", {}))


def clear():
    global _data
    with _lock:
        _data = {"verdicts": {}, "files": {}}
        _save()
