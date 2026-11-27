"""Scan lifecycle: fetch -> detect -> reason (ADK/Gemini) -> rank/score -> fix -> verify -> deliver."""
from __future__ import annotations

import asyncio
import difflib
import logging
import os
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from . import agents, github_actions, review_cache
from .detectors import AGENT_DETECTORS, DETECTORS, TYPE_TO_DETECTOR, detect_history
from .fixers import RULE_FIXERS, SUGGESTION_ONLY
from .redact import redact_text
from .repo import RepoError, RepoSnapshot, fetch_github, load_local
from .schema import Finding, rank
from .scoring import scores

log = logging.getLogger("repoguard")

AGENT_CATEGORY = {"secrets_agent": "security", "dependency_agent": "security", "code_review_agent": "security", "code_health_agent": "code_health"}
VALID_SEV = {"critical", "high", "medium", "low"}
SNAPSHOT_TTL = 60 * 60  # snapshot is dropped an hour after the scan
SCAN_LOG_DIR = Path(os.getenv("LOG_DIR", Path(__file__).resolve().parent.parent / "logs")) / "scans"


@dataclass
class Scan:
    id: str
    repo: str
    ref: str | None
    language: str
    token: str | None = field(default=None, repr=False)
    source: str = "github"
    status: str = "queued"
    mode: str = "offline"
    error: str | None = None
    created: float = field(default_factory=time.time)
    events: list[dict] = field(default_factory=list)
    agents: dict[str, str] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    dismissed: list[dict] = field(default_factory=list)
    snapshot: RepoSnapshot | None = None
    before: dict | None = None
    pr: dict | None = None
    fixing: dict | None = None  # live progress while the Fixer/Verifier run
    issues: list[dict] = field(default_factory=list)

    def log(self, agent: str, msg: str):
        ev = {"t": round(time.time() - self.created, 1), "agent": agent, "msg": redact_text(msg)}
        self.events.append(ev)
        try:  # per-scan activity file, same (redacted) text the dashboard shows
            path = SCAN_LOG_DIR / f"{time.strftime('%Y-%m-%d', time.localtime(self.created))}_{self.id}.log"
            if not path.exists():
                SCAN_LOG_DIR.mkdir(parents=True, exist_ok=True)
                header = f"RepoGuard scan {self.id}\nrepo: {self.repo}\nsource: {self.source}\nstarted: {time.ctime(self.created)}\n\n"
                path.write_text(redact_text(header), encoding="utf-8")
            with path.open("a", encoding="utf-8") as fh:
                fh.write(f"{time.strftime('%H:%M:%S')} +{ev['t']:>6}s  {agent:<18} {ev['msg']}\n")
        except OSError:
            log.warning("could not write scan log for %s", self.id)

    def public(self) -> dict:
        snap = self.snapshot
        return {
            "id": self.id, "repo": self.repo, "ref": snap.ref if snap else self.ref, "source": self.source,
            "status": self.status, "mode": self.mode, "error": self.error, "language": self.language,
            "events": self.events[-200:], "agents": self.agents,
            "findings": [f.model_dump(exclude={"meta"}) | {"followups": f.meta.get("followups", []),
                         "fixable": fixable(f), "rotatable": bool(f.meta.get("rotatable")), "auto_fix_eligible": f.confidence == "high" and fixable(f)} for f in self.findings],
            "dismissed": self.dismissed,
            "scores": scores(self.findings), "before": self.before,
            "files_scanned": len(snap.files) if snap else 0, "files_skipped": snap.skipped if snap else 0,
            "can_write": bool(snap and snap.can_write and self.token), "pr": self.pr, "issues": self.issues,
            "fixing": ({**self.fixing, "elapsed": round(time.time() - self.fixing["started"], 1)} if self.fixing else None),
        }


SCANS: dict[str, Scan] = {}


def fixable(f: Finding) -> bool:
    if f.type in SUGGESTION_ONLY or f.confidence == "low" or f.meta.get("manual"):
        return False  # manual: e.g. a secret in YAML/JSON/HTML, where no code rewrite is safe
    return f.type in RULE_FIXERS or agents.enabled()


def cleanup():
    now = time.time()
    for s in list(SCANS.values()):
        if s.snapshot and now - s.created > SNAPSHOT_TTL:
            s.snapshot = None  # short retention: drop the code


# ---------------------------------------------------------------- scanning

async def run_scan(scan: Scan):
    cleanup()
    scan.agents = {"orchestrator": "running", "secrets_agent": "idle", "dependency_agent": "idle", "code_review_agent": "idle", "code_health_agent": "idle"}
    try:
        scan.status = "fetching"
        scan.log("orchestrator", f"Reading {scan.repo} (read-only)")
        if scan.source == "local":
            snap = await asyncio.to_thread(load_local, scan.repo)
        else:
            snap = await fetch_github(scan.repo, scan.token, scan.ref, progress=lambda m: scan.log("orchestrator", m))
        scan.snapshot = snap
        scan.log("orchestrator", f"Selected {len(snap.files)} files on {snap.ref}" + (f" ({snap.skipped} skipped: too large or over limit)" if snap.skipped else ""))
        if not snap.files:
            if snap.unsupported:
                kinds = ", ".join(f"{n} {ext} file{'s' if n > 1 else ''}" for ext, n in list(snap.unsupported.items())[:6])
                raise RepoError(f"No supported files to scan. This repository has: {kinds}. "
                                "RepoGuard reads JS/TS, Python, HTML/Vue/Svelte, PHP, Ruby, Go, Java, config and Docker files.")
            raise RepoError("This branch has no files to scan.")

        scan.status = "scanning"
        candidates: dict[str, list[Finding]] = {}
        for agent, dets in AGENT_DETECTORS.items():
            scan.agents[agent] = "running"
            found: list[Finding] = []
            for d in dets:
                try:
                    found += await asyncio.to_thread(DETECTORS[d], snap.files)
                except Exception as e:  # one broken detector must not kill the scan
                    scan.log(agent, f"{d} check skipped: {type(e).__name__}")
                    log.exception("detector %s failed", d)
            if agent == "secrets_agent" and snap.history_commits:
                old = await asyncio.to_thread(detect_history, snap.history, snap.files, review_cache.rotated())
                scan.log(agent, f"Checked {snap.history_commits} recent commit(s) in git history: "
                                f"{len(old)} removed secret(s) still in history")
                found += old
            for f in found:
                f.agent = agent
            candidates[agent] = found
            scan.log(agent, f"Detectors flagged {len(found)} candidate(s)")

        if agents.enabled():
            scan.mode = "gemini"
            scan.status = "reasoning"
            try:
                results = await asyncio.wait_for(review(scan, candidates), timeout=220)
                findings = merge(scan, candidates, results)
            except Exception as e:
                scan.log("orchestrator", f"Gemini review failed ({type(e).__name__}); using detector results only")
                log.exception("gemini failed")
                findings = [f for fs in candidates.values() for f in fs]
        else:
            scan.log("orchestrator", "Offline mode (no GOOGLE_API_KEY): detector results only")
            findings = [f for fs in candidates.values() for f in fs]

        for i, f in enumerate(rank(findings), start=1):
            f.id = f"F{i}"
        scan.findings = rank(findings)
        for a in scan.agents:
            scan.agents[a] = "done"
        sc = scores(scan.findings)
        scan.log("orchestrator", f"Done: {len(scan.findings)} findings. Security {sc['security']}/100, Code Health {sc['code_health']}/100")
        scan.status = "done"
    except RepoError as e:
        scan.status, scan.error = "error", str(e)
        scan.log("orchestrator", str(e))
    except Exception as e:
        log.exception("scan failed")
        scan.status, scan.error = "error", f"Scan failed: {type(e).__name__}"
        scan.log("orchestrator", scan.error)
    finally:
        for a, s in scan.agents.items():
            if s == "running":
                scan.agents[a] = "error" if scan.status == "error" else "done"


def _candidate_dict(i: int, f: Finding) -> dict:
    return {"candidate_id": f"c{i + 1}", "type": f.type, "title": f.title, "file": f.file, "line": f.line,
            "evidence": f.evidence, "severity": f.severity, "detector_note": f.explanation}


def _norm(s: str) -> str:
    return "".join(s.split())


HARD_FACT_TYPES = {"secret_in_history", "env_file_committed", "vulnerable_dependency", "container_root", "ci_broad_permissions", "container_privileged"}


def is_hard_fact(f: Finding) -> bool:
    if f.type in HARD_FACT_TYPES:
        return True
    return f.type == "secret_leak" and not str(f.meta.get("kind", "")).startswith("hardcoded_")


MAX_CANDIDATES_PER_AGENT = 40


def _model_finding_error(nf: dict, files: dict[str, str]) -> str | None:
    path = nf.get("file", "")
    if path not in files:
        return "unknown file"
    ev = nf.get("evidence", "")
    if not ev or _norm(ev.replace("...", ""))[:60] not in _norm(redact_text(files[path])):
        return "evidence not found in file"
    return None


async def review(scan: Scan, candidates: dict[str, list[Finding]]) -> dict[str, dict]:
    """Gemini review with a per-file-version cache: unchanged code reuses the previous verdicts and
    model-only findings (stable results, no Gemini call); only new or changed code is sent to Gemini."""
    files, lang = scan.snapshot.files, scan.language
    hashes = {p: review_cache.file_hash(t) for p, t in files.items()}
    prepared: dict[str, dict] = {}
    payload, focus = {}, {}
    for agent, cands in candidates.items():
        cached_v, todo = {}, []
        for i, f in enumerate(cands):
            key = review_cache.verdict_key(agent, f.fp, hashes.get(f.file, ""), lang)
            hit = review_cache.get_verdict(key)
            if hit is not None:
                cached_v[f"c{i + 1}"] = hit
            elif len(todo) < MAX_CANDIDATES_PER_AGENT:
                todo.append((i, f, key))
        # files this agent has never reviewed in their current version
        changed = [p for p in files if review_cache.get_file(review_cache.file_key(agent, p, hashes[p], lang)) is None]
        needs_call = bool(todo) or (agent == "code_review_agent" and bool(changed))
        prepared[agent] = {"cached": cached_v, "todo": todo, "changed": changed, "call": needs_call}
        if needs_call:
            payload[agent] = [_candidate_dict(i, f) for i, f, _ in todo]
            focus[agent] = changed
        reused = len(cached_v)
        if not needs_call:
            scan.log(agent, f"No changes since the last review; reusing {reused} verdict(s)" if (cands or reused) else "Nothing to review")
        elif reused or len(changed) < len(files):
            scan.log(agent, f"Reusing {reused} cached verdict(s); reviewing {len(todo)} new candidate(s) in {len(changed)} changed file(s)")

    if payload:
        scan.log("orchestrator", f"Handing {sum(map(len, payload.values()))} candidate(s) to {len(payload)} Gemini specialist(s) (Google ADK, parallel)")
        fresh = await agents.run_specialists(scan.id, files, payload, lang, on_event=scan.log, focus=focus)
    else:
        scan.log("orchestrator", "Every file was already reviewed in this version: using cached Gemini results")
        fresh = {}

    results: dict[str, dict] = {}
    new_v, new_files = {}, {}
    for agent, p in prepared.items():
        res = fresh.get(agent) or {}
        ok = bool(res) or not p["call"]  # reviewed now, or fully covered by the cache
        verdicts = dict(p["cached"])
        sent = {f"c{i + 1}": key for i, _, key in p["todo"]}
        for v in res.get("verdicts", []) or []:
            if isinstance(v, dict) and v.get("candidate_id") in sent:
                verdicts[v["candidate_id"]] = v
                new_v[sent[v["candidate_id"]]] = {k: v.get(k) for k in ("keep", "severity", "explanation", "impact")}
        # model-only findings: changed files take Gemini's fresh report, unchanged files the cached one
        by_file: dict[str, list] = {}
        if res:
            for nf in res.get("new_findings", []) or []:
                if not isinstance(nf, dict):
                    continue
                err = _model_finding_error(nf, files)
                if err:
                    scan.log(agent, f"Dropped a model finding without valid evidence ({err})")
                    continue
                if nf["file"] in p["changed"]:
                    by_file.setdefault(nf["file"], []).append(
                        {k: nf.get(k) for k in ("type", "title", "severity", "file", "line", "evidence", "explanation", "impact")})
            for path in p["changed"]:
                new_files[review_cache.file_key(agent, path, hashes[path], lang)] = by_file.get(path, [])
        new_findings = [nf for lst in by_file.values() for nf in lst]
        for path in files:
            if path not in p["changed"]:
                new_findings += review_cache.get_file(review_cache.file_key(agent, path, hashes[path], lang)) or []
        results[agent] = {"verdicts": list({**verdicts}.items()), "new_findings": new_findings, "reviewed": ok}
    review_cache.store(new_v, new_files)
    return results


def merge(scan: Scan, candidates: dict[str, list[Finding]], results: dict[str, dict]) -> list[Finding]:
    """Apply Gemini verdicts to detector candidates and validate model-only findings."""
    out: list[Finding] = []
    files = scan.snapshot.files
    for agent, cands in candidates.items():
        res = results.get(agent) or {}
        verdicts = {cid: v for cid, v in res.get("verdicts", []) if isinstance(v, dict)}
        reviewed = res.get("reviewed", False)
        if not reviewed:
            scan.log(agent, "No usable Gemini output; keeping detector results")
        for i, f in enumerate(cands):
            v = verdicts.get(f"c{i + 1}")
            if v is None:
                if reviewed and f.confidence == "medium":
                    f.confidence = "low"  # heuristic match Gemini did not confirm
                out.append(f)
                continue
            if v.get("keep") is False:
                if is_hard_fact(f):
                    # exact rule match (known key format, committed .env, OSV advisory): the model may not drop it
                    scan.log(agent, f"Gemini wanted to dismiss '{f.title}', but exact rule matches cannot be dismissed")
                    out.append(f)
                    continue
                scan.dismissed.append({"title": f.title, "file": f.file, "line": f.line, "reason": v.get("explanation", "")[:300]})
                continue
            if v.get("severity") in VALID_SEV:
                f.severity = v["severity"]
            f.explanation = (v.get("explanation") or f.explanation)[:600]
            f.impact = (v.get("impact") or f.impact)[:200]
            f.source, f.confidence = "both", "high"
            out.append(f)
        existing = {(f.file, f.line) for f in out}
        for nf in res.get("new_findings", []) or []:
            try:
                err = _model_finding_error(nf, files)
                if err:
                    raise ValueError(err)
                path, ev = nf["file"], nf["evidence"]
                f = Finding(
                    category=AGENT_CATEGORY[agent], type=nf.get("type") or "gemini_finding", title=nf.get("title", "")[:160],
                    severity=nf.get("severity") if nf.get("severity") in VALID_SEV else "medium", confidence="medium",
                    file=path, line=int(nf.get("line") or 0), evidence=redact_text(ev), explanation=nf.get("explanation", "")[:600],
                    impact=nf.get("impact", "")[:200], source="gemini", agent=agent,
                    meta={"fp": f"g:{_norm(ev)[:80]}"},
                )
                if (f.file, f.line) in existing:
                    continue
                out.append(f)
                existing.add((f.file, f.line))
            except Exception as e:
                scan.log(agent, f"Dropped a model finding without valid evidence ({e})")
        if reviewed and (cands or res.get("new_findings")):
            kept = sum(1 for f in out if f.agent == agent)
            scan.log(agent, f"Gemini review complete: {kept} kept")
    if scan.dismissed:
        scan.log("orchestrator", f"Gemini dismissed {len(scan.dismissed)} false alarm(s)")
    return out


# ---------------------------------------------------------------- fix + verify

def unified_diff(old: dict[str, str], patch: dict[str, str | None]) -> str:
    chunks = []
    for path, new in patch.items():
        a = old.get(path, "")
        b = new or ""
        chunks.append("".join(difflib.unified_diff(
            a.splitlines(keepends=True), b.splitlines(keepends=True),
            fromfile=f"a/{path}" if path in old else "/dev/null", tofile=f"b/{path}" if new is not None else "/dev/null")))
    return redact_text("".join(chunks))


async def check_gone(f: Finding, files: dict[str, str], patched: dict[str, str]) -> tuple[bool, str]:
    """Verifier: re-run the same check on the patched files."""
    if f.source == "gemini" or (f.type == "missing_authorization" and agents.enabled()):
        if not agents.enabled():
            return False, "Gemini is needed to verify this finding"
        return await agents.gemini_verify(_finding_brief(f), f.file, patched.get(f.file, ""))
    det = TYPE_TO_DETECTOR.get(f.type)
    if not det:
        return False, "No check available"
    scope = {p: c for p, c in patched.items() if c is not None}
    # detectors that look across files (unused deps) need the rest of the repo too
    if det in ("unused_deps", "duplicates"):
        scope = {**files, **scope}
        for p, c in patched.items():
            if c is None:
                scope.pop(p, None)
    remaining = [x for x in await asyncio.to_thread(DETECTORS[det], scope) if x.fp == f.fp]
    return (not remaining), ("Re-ran the check: finding is gone" if not remaining else "Re-ran the check: finding still present")


def _finding_brief(f: Finding) -> dict:
    return {k: getattr(f, k) for k in ("type", "title", "severity", "file", "line", "evidence", "explanation")}


GEMINI_FIRST = {"missing_authorization"}


async def make_fix(f: Finding, files: dict[str, str]) -> tuple[dict | None, str]:
    if f.type in GEMINI_FIRST and agents.enabled() and f.file in files:
        res = await agents.gemini_fix(_finding_brief(f), f.file, files[f.file])
        if res:
            return {f.file: res[0]}, res[1]
    if f.type in RULE_FIXERS:
        res = RULE_FIXERS[f.type](f, files)
        if res:
            return res
    if agents.enabled() and f.file in files:
        res = await agents.gemini_fix(_finding_brief(f), f.file, files[f.file])
        if res:
            return {f.file: res[0]}, res[1]
    return None, "No safe automatic fix"


def _step(scan: Scan, f: Finding, agent: str, step: str):
    """Live progress for the dashboard: which finding, which agent, what it is doing."""
    if scan.fixing is not None:
        scan.fixing.update({"current": f.id, "title": f.title, "agent": agent, "step": step})
    scan.agents["fixer_agent"] = "running" if agent == "fixer_agent" else "idle"
    scan.agents["verifier_agent"] = "running" if agent == "verifier_agent" else "idle"


async def fix_and_verify(scan: Scan, f: Finding) -> Finding:
    files = scan.snapshot.files
    if not fixable(f):
        f.fix_status, f.fix_note = "none", "Suggestion only: review manually"
        return f
    _step(scan, f, "fixer_agent", "Writing a patch")
    scan.log("fixer_agent", f"Writing patch for {f.id}: {f.title}")
    patch, note = await make_fix(f, files)
    if not patch:
        f.fix_status, f.fix_note = "failed", note
        scan.log("fixer_agent", f"{f.id}: {note}")
        return f
    _step(scan, f, "verifier_agent", "Re-running the check on the patched code")
    patched = {**files, **patch}
    ok, reason = await check_gone(f, files, patched)
    scan.log("verifier_agent", f"{f.id}: {reason}")
    if not ok and agents.enabled() and f.file in files:  # retry once with feedback
        _step(scan, f, "fixer_agent", "Retrying with the Verifier's feedback")
        scan.log("fixer_agent", f"{f.id}: retrying with verifier feedback")
        res = await agents.gemini_fix(_finding_brief(f), f.file, files[f.file], previous_attempt=reason)
        if res:
            patch, note = {f.file: res[0]}, res[1]
            _step(scan, f, "verifier_agent", "Checking the second attempt")
            ok, reason = await check_gone(f, files, {**files, **patch})
            scan.log("verifier_agent", f"{f.id} (retry): {reason}")
    f.patch, f.fix_diff = patch, unified_diff(files, patch)
    f.fix_status, f.fix_note = ("verified", note) if ok else ("failed", f"{note}. Verifier: {reason}")
    return f


async def run_fixes(scan: Scan, targets: list[Finding]):
    """Fix + verify each target in turn, reporting progress in scan.fixing (runs in the background)."""
    scan.fixing = {"total": len(targets), "done": 0, "verified": 0, "failed": 0, "started": time.time(),
                   "current": None, "title": "", "agent": "fixer_agent", "step": "Starting"}
    try:
        for f in targets:
            await fix_and_verify(scan, f)
            scan.fixing["done"] += 1
            scan.fixing["verified" if f.fix_status == "verified" else "failed"] += 1
        took = time.time() - scan.fixing["started"]
        scan.log("orchestrator", f"Fixes done in {took:.0f}s: {scan.fixing['verified']} verified, {scan.fixing['failed']} not verified")
    except Exception as e:
        log.exception("fix run failed")
        scan.log("orchestrator", f"Fixing stopped: {type(e).__name__}")
    finally:
        scan.fixing = None
        scan.agents["fixer_agent"] = scan.agents["verifier_agent"] = "done"


def relocate(f: Finding, old_text: str, new_text: str) -> Finding | None:
    """Copy of `f` with line numbers moved to where the flagged line sits in `new_text`
    (earlier fixes in the same file may have added or removed lines above it)."""
    old, new = old_text.splitlines(), new_text.splitlines()
    if not f.line or f.line > len(old):
        return f.model_copy(deep=True)
    target = old[f.line - 1]
    hits = [i + 1 for i, l in enumerate(new) if l == target]
    if not hits:
        return None  # the flagged line itself was changed by another fix
    new_line = min(hits, key=lambda n: abs(n - f.line))
    delta = new_line - f.line
    g = f.model_copy(deep=True)
    g.line = new_line
    for k in ("start", "end"):
        if k in g.meta:
            g.meta[k] += delta
    return g


def rebase_patch(patch: dict[str, str | None], original: dict[str, str], working: dict[str, str]) -> dict | None:
    """Replay the changed lines of a patch (made against `original`) onto `working`.
    Each changed block is found by its exact content; returns None if any block is ambiguous or gone."""
    out: dict[str, str | None] = {}
    for path, new_content in patch.items():
        base, cur = original.get(path), working.get(path)
        if new_content is None or base is None or cur is None:
            return None
        a, b = base.splitlines(keepends=True), new_content.splitlines(keepends=True)
        lines = cur.splitlines(keepends=True)
        ops = [op for op in difflib.SequenceMatcher(a=a, b=b, autojunk=False).get_opcodes() if op[0] != "equal"]
        for tag, i1, i2, j1, j2 in reversed(ops):
            block = a[i1:i2] if i2 > i1 else a[max(0, i1 - 1):i1]  # pure insert: anchor on the line before
            if not block:
                pos = 0
            else:
                starts = [k for k in range(len(lines) - len(block) + 1) if lines[k:k + len(block)] == block]
                if len(starts) != 1:
                    return None
                pos = starts[0]
            if i2 > i1:
                lines[pos:pos + len(block)] = b[j1:j2]
            else:
                lines[pos + len(block):pos + len(block)] = b[j1:j2]
        out[path] = "".join(lines)
    return out


def combined_patch(scan: Scan, approved: list[Finding]) -> tuple[dict[str, str | None], list[Finding], list[str]]:
    """Apply approved fixes one after another on a working copy so fixes to the same file stack."""
    original = scan.snapshot.files
    working = dict(original)
    changed: dict[str, str | None] = {}
    applied, skipped = [], []
    for f in approved:
        untouched = f.patch and all(working.get(p) == original.get(p) for p in f.patch)
        res = None
        if not untouched and f.type in RULE_FIXERS and f.file in working:
            # deterministic: re-apply on top of earlier fixes, with line numbers moved to where the code is now
            moved = relocate(f, original.get(f.file, ""), working[f.file])
            if moved:
                res = RULE_FIXERS[f.type](moved, working)
                f.meta["followups"] = moved.meta.get("followups", f.meta.get("followups", []))
        if not untouched and not res and f.patch:
            rebased = rebase_patch(f.patch, original, working)  # model-written patch: replay only its changed lines
            res = (rebased, "") if rebased else None
        if untouched:
            patch = f.patch  # exactly the patch the Verifier checked
        elif res:
            patch = res[0]
        else:
            skipped.append(f"{f.id} ({f.title}): conflicts with another fix in the same file; apply it in a second pass")
            continue
        for p, c in patch.items():
            changed[p] = c
            if c is None:
                working.pop(p, None)
            else:
                working[p] = c
        applied.append(f)
    return changed, applied, skipped


async def open_pr(scan: Scan) -> dict:
    approved = [f for f in scan.findings if f.fix_status == "approved"]
    if not approved:
        raise ValueError("Approve at least one verified fix first")
    changed, applied, skipped = combined_patch(scan, approved)
    if scan.source == "local":
        root = Path(scan.snapshot.local_root)
        for p, c in changed.items():
            target = (root / p).resolve()
            if root not in target.parents:
                continue
            if c is None:
                target.unlink(missing_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(c, encoding="utf-8", newline="")
        scan.pr = {"url": None, "branch": "local", "applied": [f.id for f in applied], "skipped": skipped,
                   "message": f"Applied {len(applied)} fix(es) to the local folder. Scan again to see the new scores."}
    else:
        if not scan.token:
            raise ValueError("A GitHub token with write access is needed to open a pull request")
        res = await github_actions.open_fix_pr(scan.snapshot, scan.token, applied, changed)
        scan.pr = res | {"applied": [f.id for f in applied], "skipped": skipped}
    scan.log("orchestrator", f"Delivered {len(applied)} fix(es)" + (f" -> {scan.pr['url']}" if scan.pr.get("url") else ""))
    return scan.pr


def new_scan(repo: str, ref: str | None, token: str | None, language: str, source: str, previous: str | None) -> Scan:
    scan = Scan(id=uuid.uuid4().hex[:12], repo=repo, ref=ref, token=token, language=language, source=source)
    if previous and previous in SCANS:
        scan.before = scores(SCANS[previous].findings) | {"scan_id": previous}
    SCANS[scan.id] = scan
    return scan
