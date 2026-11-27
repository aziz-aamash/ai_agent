from __future__ import annotations

import asyncio
import logging
import os
import time

from pathlib import Path

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

from fastapi import FastAPI, HTTPException  # noqa: E402
from fastapi.middleware.cors import CORSMiddleware  # noqa: E402
from pydantic import BaseModel  # noqa: E402

from . import agents, github_actions, review_cache  # noqa: E402
from .pipeline import SCANS, Scan, fixable, new_scan, open_pr, run_fixes, run_scan  # noqa: E402
from .repo import local_scan_allowed  # noqa: E402

def setup_logging():
    """Console + backend/logs/repoguard.log (rotated: 1 MB x 5). Per-scan activity goes to logs/scans/."""
    from logging.handlers import RotatingFileHandler

    LOG_DIR.mkdir(parents=True, exist_ok=True)
    fmt = logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    file_handler = RotatingFileHandler(LOG_DIR / "repoguard.log", maxBytes=1_000_000, backupCount=5, encoding="utf-8")
    file_handler.setFormatter(fmt)
    logging.basicConfig(level=logging.INFO, format="%(levelname)-7s %(name)s: %(message)s")
    logging.getLogger().addHandler(file_handler)
    for name in ("uvicorn.error", "uvicorn.access"):  # uvicorn's loggers don't propagate to root
        logging.getLogger(name).addHandler(file_handler)
    # the dashboard polls GET /api/scans/<id> every 0.8s; keep those out of the file and console
    logging.getLogger("uvicorn.access").addFilter(lambda r: '"GET /api/scans/' not in r.getMessage())
    logging.getLogger("httpx").setLevel(logging.WARNING)  # skip one line per fetched file


LOG_DIR = Path(os.getenv("LOG_DIR", Path(__file__).resolve().parent.parent / "logs"))
setup_logging()
app = FastAPI(title="RepoGuard API")
app.add_middleware(
    CORSMiddleware,
    allow_origins=os.getenv("FRONTEND_ORIGIN", "http://localhost:3000").split(","),
    allow_methods=["*"], allow_headers=["*"],
)
_tasks: set[asyncio.Task] = set()


def _bg(coro):
    t = asyncio.create_task(coro)
    _tasks.add(t)
    t.add_done_callback(_tasks.discard)


def server_token_allowed() -> bool:
    """The owner's GITHUB_TOKEN is only used for visitors when explicitly enabled (e.g. a local demo).
    Never enable this on a public deployment: every visitor would act with the owner's GitHub access."""
    return os.getenv("ALLOW_SERVER_TOKEN", "false").lower() == "true"


def get_scan(scan_id: str) -> Scan:
    s = SCANS.get(scan_id)
    if not s:
        raise HTTPException(404, "Scan not found")
    return s


def need_snapshot(s: Scan):
    if s.status != "done":
        raise HTTPException(409, "Scan is not finished")
    if not s.snapshot:
        raise HTTPException(410, "Scanned code was deleted (retention limit). Scan again.")


class ScanRequest(BaseModel):
    repo: str
    ref: str | None = None
    token: str | None = None
    language: str = "en"
    source: str = "github"  # "github" | "local"
    previous_scan_id: str | None = None


@app.get("/api/health")
def health():
    return {"ok": True, "gemini": agents.enabled(), "model": (agents.last_model_used or agents.models()[0]) if agents.enabled() else None,
            "local_scan": local_scan_allowed(), "server_token": server_token_allowed() and bool(os.getenv("GITHUB_TOKEN"))}


@app.post("/api/scans")
async def create_scan(req: ScanRequest):
    if req.source == "local" and not local_scan_allowed():
        raise HTTPException(403, "Local scans are disabled on this server")
    token = (req.token or "").strip() or None
    if not token and server_token_allowed():
        token = os.getenv("GITHUB_TOKEN", "").strip() or None
    scan = new_scan(req.repo, req.ref, token, req.language, req.source, req.previous_scan_id)
    _bg(run_scan(scan))
    return {"id": scan.id}


@app.get("/api/scans/{scan_id}")
def read_scan(scan_id: str):
    return get_scan(scan_id).public()


@app.delete("/api/scans/{scan_id}")
def delete_scan(scan_id: str):
    SCANS.pop(scan_id, None)
    return {"deleted": True}


def _finding(s: Scan, fid: str):
    f = next((x for x in s.findings if x.id == fid), None)
    if not f:
        raise HTTPException(404, "Finding not found")
    return f


def _start_fixes(s: Scan, targets: list) -> dict:
    """Fixing runs in the background; the dashboard follows progress through GET /api/scans/{id}."""
    if s.fixing:
        raise HTTPException(409, "Fixes are already running for this scan")
    if targets:
        s.fixing = {"total": len(targets), "done": 0, "verified": 0, "failed": 0, "started": time.time(),
                    "current": targets[0].id, "title": targets[0].title, "agent": "fixer_agent", "step": "Starting"}
        _bg(run_fixes(s, targets))
    return s.public()


@app.post("/api/scans/{scan_id}/findings/{fid}/fix")
async def fix_one(scan_id: str, fid: str):
    s = get_scan(scan_id)
    need_snapshot(s)
    return _start_fixes(s, [_finding(s, fid)])


@app.post("/api/scans/{scan_id}/autofix")
async def autofix(scan_id: str):
    """Generate + verify fixes for every high-confidence fixable finding (still needs approval)."""
    s = get_scan(scan_id)
    need_snapshot(s)
    targets = [f for f in s.findings if f.confidence == "high" and fixable(f) and f.fix_status in ("none", "failed")]
    return _start_fixes(s, targets)


@app.post("/api/scans/{scan_id}/findings/{fid}/rotated")
def mark_rotated(scan_id: str, fid: str):
    """The human confirms the leaked key was replaced. Its copy in git history is then harmless, so
    RepoGuard stops reporting it (remembered across scans)."""
    s = get_scan(scan_id)
    f = _finding(s, fid)
    if not f.meta.get("rotatable"):
        raise HTTPException(400, "Only secrets found in git history can be marked as rotated")
    review_cache.mark_rotated(f.meta["fp"], f"{s.repo} {f.file} commit {str(f.meta.get('commit', ''))[:7]}")
    s.findings = [x for x in s.findings if x.id != fid]
    s.log("human", f"Confirmed the {f.meta.get('kind', 'secret').replace('_', ' ')} from {f.file} was rotated")
    return s.public()


class Selection(BaseModel):
    finding_ids: list[str]


@app.post("/api/scans/{scan_id}/fix-selected")
async def fix_selected(scan_id: str, body: Selection):
    """Fix + verify the findings the human ticked, including medium-confidence (model-only) ones:
    choosing them is the human decision the confidence rules ask for."""
    s = get_scan(scan_id)
    need_snapshot(s)
    chosen = set(body.finding_ids)
    targets = [f for f in s.findings if f.id in chosen and fixable(f) and f.fix_status in ("none", "failed")]
    if not targets:
        raise HTTPException(400, "None of the selected findings can be fixed automatically (suggestions only, or already fixed)")
    return _start_fixes(s, targets)


class Approve(BaseModel):
    approved: bool = True


@app.post("/api/scans/{scan_id}/findings/{fid}/approve")
def approve(scan_id: str, fid: str, body: Approve):
    s = get_scan(scan_id)
    f = _finding(s, fid)
    if body.approved:
        if f.fix_status != "verified":
            raise HTTPException(409, "Only verified fixes can be approved")
        f.fix_status = "approved"
        s.log("human", f"Approved fix for {f.id}")
    elif f.fix_status == "approved":
        f.fix_status = "verified"
    return s.public()


@app.post("/api/scans/{scan_id}/approve-all")
def approve_all(scan_id: str):
    """The human approves every verified fix in one click (still an explicit human action)."""
    s = get_scan(scan_id)
    ids = [f.id for f in s.findings if f.fix_status == "verified"]
    for f in s.findings:
        if f.fix_status == "verified":
            f.fix_status = "approved"
    if ids:
        s.log("human", f"Approved {len(ids)} verified fix(es): {', '.join(ids)}")
    return s.public()


class PrReq(BaseModel):
    token: str | None = None


@app.post("/api/scans/{scan_id}/pr")
async def create_pr(scan_id: str, body: PrReq | None = None):
    s = get_scan(scan_id)
    need_snapshot(s)
    new_token = (body.token if body else None) or None
    if new_token and s.source == "github":
        # token supplied at PR time: check it can write to this repository before using it
        ok, why = await github_actions.check_write_access(s.snapshot, new_token.strip())
        if not ok:
            raise HTTPException(403, why)
        s.token, s.snapshot.can_write = new_token.strip(), True
        s.log("orchestrator", "Write access confirmed for the fix pull request")
    try:
        await open_pr(s)
    except ValueError as e:
        raise HTTPException(400, str(e))
    except Exception as e:
        logging.exception("PR failed")
        raise HTTPException(502, f"GitHub refused the change: {e}")
    return s.public()


class IssueReq(BaseModel):
    finding_ids: list[str]


@app.post("/api/scans/{scan_id}/issues")
async def create_issues(scan_id: str, body: IssueReq):
    s = get_scan(scan_id)
    need_snapshot(s)
    if s.source != "github" or not s.token:
        raise HTTPException(400, "Creating issues needs a GitHub repository and a token")
    chosen = [f for f in s.findings if f.id in body.finding_ids]
    try:
        s.issues += await github_actions.create_issues(s.snapshot, s.token, chosen)
    except Exception as e:
        raise HTTPException(502, f"GitHub refused the change: {e}")
    s.log("orchestrator", f"Created {len(chosen)} GitHub issue(s)")
    return s.public()
