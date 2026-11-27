"""Repository snapshot: fetched read-only through the GitHub REST API (or a local folder
for offline testing). Kept in memory only and dropped when the scan is discarded."""
from __future__ import annotations

import asyncio
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

import httpx

API = "https://api.github.com"

SCAN_EXT = {
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".json", ".yml", ".yaml",
    ".env", ".toml", ".ini", ".cfg", ".sh", ".php", ".rb", ".go", ".java", ".prisma",
    ".html", ".htm", ".vue", ".svelte", ".astro",
}
SCAN_NAMES = {"Dockerfile", "docker-compose.yml", ".env", "package.json", "requirements.txt"}
SKIP_DIRS = {"node_modules", ".git", "dist", "build", ".next", "out", "coverage", "vendor", "__pycache__", ".venv", "venv"}
SKIP_FILES = {"yarn.lock", "pnpm-lock.yaml"}
MAX_FILE_BYTES = 200_000
MAX_FILES = 400


class RepoError(Exception):
    pass


@dataclass
class RepoSnapshot:
    owner: str
    name: str
    ref: str
    default_branch: str
    files: dict[str, str] = field(default_factory=dict)
    shas: dict[str, str] = field(default_factory=dict)
    local_root: str | None = None
    can_write: bool = False
    skipped: int = 0
    unsupported: dict[str, int] = field(default_factory=dict)
    # lines ADDED in recent commits: {sha, date, path, line}. Raw text stays in memory only.
    history: list[dict] = field(default_factory=list)
    history_commits: int = 0

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.name}"


def parse_repo_url(url: str) -> tuple[str, str]:
    url = url.strip().removesuffix(".git").rstrip("/")
    m = re.search(r"(?:github\.com[/:])?([\w.-]+)/([\w.-]+)$", url)
    if not m:
        raise RepoError("Use a GitHub repository like owner/name or https://github.com/owner/name")
    return m.group(1), m.group(2)


def wanted(path: str) -> bool:
    parts = path.split("/")
    if any(p in SKIP_DIRS for p in parts[:-1]):
        return False
    base = parts[-1]
    if base in SKIP_FILES:
        return False
    if base in SCAN_NAMES or base.startswith(".env") or base.startswith("Dockerfile"):
        return True
    return Path(base).suffix.lower() in SCAN_EXT


def count_types(paths: list[str]) -> dict[str, int]:
    out: dict[str, int] = {}
    for p in paths:
        base = p.rsplit("/", 1)[-1]
        ext = Path(base).suffix.lower() or base
        out[ext] = out.get(ext, 0) + 1
    return dict(sorted(out.items(), key=lambda kv: -kv[1]))


def headers(token: str | None) -> dict:
    h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "RepoGuard"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


async def fetch_github(repo_url: str, token: str | None, ref: str | None = None, progress=None) -> RepoSnapshot:
    owner, name = parse_repo_url(repo_url)
    async with httpx.AsyncClient(headers=headers(token), timeout=30) as c:
        r = await c.get(f"{API}/repos/{owner}/{name}")
        if r.status_code == 404:
            raise RepoError("Repository not found, or this token has no access to it. RepoGuard only scans repositories you can read.")
        if r.status_code == 401:
            raise RepoError("GitHub rejected the token.")
        if r.status_code == 403:
            raise RepoError("GitHub rate limit or permission error. Add a token and try again.")
        r.raise_for_status()
        meta = r.json()
        api_left = int(r.headers.get("x-ratelimit-remaining", "60"))
        default_branch = meta["default_branch"]
        ref = ref or default_branch
        perms = meta.get("permissions") or {}
        snap = RepoSnapshot(owner, name, ref, default_branch, can_write=bool(perms.get("push")))

        t = await c.get(f"{API}/repos/{owner}/{name}/git/trees/{ref}", params={"recursive": "1"})
        if t.status_code != 200:
            raise RepoError(f"Could not read branch '{ref}'.")
        blobs = [e for e in t.json()["tree"] if e["type"] == "blob"]
        tree = [e for e in blobs if wanted(e["path"])]
        snap.unsupported = count_types([e["path"] for e in blobs if not wanted(e["path"])])
        big = [e for e in tree if e.get("size", 0) > MAX_FILE_BYTES]
        tree = [e for e in tree if e.get("size", 0) <= MAX_FILE_BYTES]
        snap.skipped = len(big) + max(0, len(tree) - MAX_FILES)
        tree = tree[:MAX_FILES]

        sem = asyncio.Semaphore(12)
        done = 0

        async def get(entry):
            nonlocal done
            async with sem:
                if token:
                    resp = await c.get(entry["url"], headers={"Accept": "application/vnd.github.raw+json"})
                else:  # raw host does not count against the 60/hr anonymous API limit
                    resp = await c.get(f"https://raw.githubusercontent.com/{owner}/{name}/{ref}/{entry['path']}")
                done += 1
                if progress and done % 20 == 0:
                    progress(f"Fetched {done}/{len(tree)} files")
                if resp.status_code == 200:
                    try:
                        snap.files[entry["path"]] = resp.content.decode("utf-8")
                        snap.shas[entry["path"]] = entry["sha"]
                    except UnicodeDecodeError:
                        pass

        await asyncio.gather(*(get(e) for e in tree))
        await fetch_history(c, snap, token, progress, api_left - 2)
    return snap


HISTORY_COMMITS_WITH_TOKEN = 50
HISTORY_COMMITS_ANON = 10  # anonymous GitHub API allows 60 requests/hour, so stay small


def added_lines(patch: str, path: str, sha: str, date: str) -> list[dict]:
    return [{"sha": sha, "date": date, "path": path, "line": l[1:]}
            for l in (patch or "").splitlines() if l.startswith("+") and not l.startswith("+++")]


async def fetch_history(c: httpx.AsyncClient, snap: RepoSnapshot, token: str | None, progress=None, api_left: int = 60):
    """Recent commits' added lines, to find secrets that were removed from the code but remain in history.
    Best effort: a rate limit or error only skips this step."""
    n = HISTORY_COMMITS_WITH_TOKEN if token else HISTORY_COMMITS_ANON
    # each commit costs one API request: only use spare quota, keep a reserve so scans never hit the limit
    reserve = 100 if token else 25
    n = min(n, api_left - reserve - 1)
    if n < 3:
        if progress:
            progress("Git history skipped to save GitHub API quota" + ("" if token else ": add a token to include it"))
        return
    try:
        r = await c.get(f"{API}/repos/{snap.full_name}/commits", params={"sha": snap.ref, "per_page": n})
        if r.status_code != 200:
            if progress:
                progress(f"Git history skipped (GitHub returned {r.status_code})")
            return
        commits = r.json()
        sem = asyncio.Semaphore(8)

        async def one(cm):
            async with sem:
                d = await c.get(f"{API}/repos/{snap.full_name}/commits/{cm['sha']}")
                if d.status_code != 200:
                    return []
                date = (cm.get("commit", {}).get("committer") or {}).get("date", "")
                return [ln for f in d.json().get("files", []) if wanted(f.get("filename", ""))
                        for ln in added_lines(f.get("patch", ""), f["filename"], cm["sha"], date)]

        for lines in await asyncio.gather(*(one(cm) for cm in commits)):
            snap.history.extend(lines)
        snap.history_commits = len(commits)
    except httpx.HTTPError:
        if progress:
            progress("Git history skipped (network error)")


def local_history(root: Path, n: int = 100) -> tuple[list[dict], int]:
    """Added lines from the last n commits of a local git repository (if it is one)."""
    import subprocess
    if not (root / ".git").exists():
        return [], 0
    try:
        out = subprocess.run(["git", "-C", str(root), "log", f"-n{n}", "-p", "--no-color", "--format=@@COMMIT %H %cI"],
                             capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        return [], 0
    lines, sha, date, path, commits = [], "", "", "", 0
    for l in out.splitlines():
        if l.startswith("@@COMMIT "):
            _, sha, date = (l.split(" ", 2) + [""])[:3]
            commits += 1
        elif l.startswith("+++ "):
            path = l[6:] if l.startswith("+++ b/") else ""
        elif l.startswith("+") and path and wanted(path):
            lines.append({"sha": sha, "date": date, "path": path, "line": l[1:]})
    return lines, commits


def load_local(path: str) -> RepoSnapshot:
    root = Path(path).resolve()
    if not root.is_dir():
        raise RepoError(f"Local folder not found: {path}")
    snap = RepoSnapshot("local", root.name, "local", "local", local_root=str(root))
    left_out = []
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_file() and not wanted(rel) and not any(d in SKIP_DIRS for d in rel.split("/")[:-1]):
            left_out.append(rel)
        if p.is_file() and wanted(rel) and p.stat().st_size <= MAX_FILE_BYTES:
            try:
                snap.files[rel] = p.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
        if len(snap.files) >= MAX_FILES:
            break
    snap.unsupported = count_types(left_out)
    snap.history, snap.history_commits = local_history(root)
    return snap


def local_scan_allowed() -> bool:
    return os.getenv("ALLOW_LOCAL_SCAN", "true").lower() == "true"
