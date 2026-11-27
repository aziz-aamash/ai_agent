"""Write actions on GitHub. Only called after a human approves. Never merges."""
from __future__ import annotations

import base64
import time

import httpx

from .repo import API, RepoSnapshot, headers
from .schema import Finding

SEV_EMOJI = {"critical": "🟥", "high": "🟧", "medium": "🟨", "low": "⬜"}


def issue_body(f: Finding) -> str:
    return (
        f"**Severity:** {f.severity} · **Confidence:** {f.confidence} · **Category:** {f.category}\n\n"
        f"**Where:** `{f.file}:{f.line}`\n\n"
        f"**Evidence**\n```\n{f.evidence}\n```\n\n"
        f"**Why it matters**\n{f.explanation}\n\n"
        f"**Impact:** {f.impact}\n\n"
        + (f"**Suggested patch**\n```diff\n{f.fix_diff}\n```\n\n" if f.fix_diff else "")
        + "_Found by RepoGuard, a first-pass AI review. Not a guarantee that the repository is secure._"
    )


async def check_write_access(snap: RepoSnapshot, token: str) -> tuple[bool, str]:
    async with httpx.AsyncClient(headers=headers(token), timeout=20) as c:
        r = await c.get(f"{API}/repos/{snap.full_name}")
    if r.status_code == 401:
        return False, "GitHub rejected this token (wrong, expired or revoked)."
    if r.status_code == 404:
        return False, f"This token cannot see {snap.full_name}. Give it access to this repository."
    if r.status_code != 200:
        return False, f"GitHub returned {r.status_code} while checking the token."
    if not (r.json().get("permissions") or {}).get("push"):
        return False, ("This token can read the repository but not write to it. Set Contents and "
                       "Pull requests to 'Read and write' for this repository.")
    return True, ""


async def create_issues(snap: RepoSnapshot, token: str, findings: list[Finding]) -> list[dict]:
    out = []
    async with httpx.AsyncClient(headers=headers(token), timeout=30) as c:
        for f in findings:
            r = await c.post(
                f"{API}/repos/{snap.full_name}/issues",
                json={"title": f"[RepoGuard] {f.title}", "body": issue_body(f), "labels": ["repoguard", f.category, f.severity]},
            )
            if r.status_code == 422:  # labels may not be allowed; retry without
                r = await c.post(f"{API}/repos/{snap.full_name}/issues", json={"title": f"[RepoGuard] {f.title}", "body": issue_body(f)})
            r.raise_for_status()
            out.append({"finding_id": f.id, "url": r.json()["html_url"]})
    return out


async def open_fix_pr(snap: RepoSnapshot, token: str, findings: list[Finding], patched: dict[str, str]) -> dict:
    """Create a branch, commit each patched file, open a PR. `patched` maps path -> new content
    ('' + meta deleted=True handled by caller passing None)."""
    branch = f"repoguard/fixes-{int(time.time())}"
    async with httpx.AsyncClient(headers=headers(token), timeout=30) as c:
        base = await c.get(f"{API}/repos/{snap.full_name}/git/ref/heads/{snap.ref}")
        base.raise_for_status()
        sha = base.json()["object"]["sha"]
        r = await c.post(f"{API}/repos/{snap.full_name}/git/refs", json={"ref": f"refs/heads/{branch}", "sha": sha})
        r.raise_for_status()

        for path, content in patched.items():
            # current blob sha on the new branch
            cur = await c.get(f"{API}/repos/{snap.full_name}/contents/{path}", params={"ref": branch})
            file_sha = cur.json().get("sha") if cur.status_code == 200 else None
            if content is None:
                if file_sha:
                    rr = await c.request("DELETE", f"{API}/repos/{snap.full_name}/contents/{path}",
                                         json={"message": f"RepoGuard: remove {path}", "sha": file_sha, "branch": branch})
                    rr.raise_for_status()
                continue
            body = {
                "message": f"RepoGuard: fix {path}",
                "content": base64.b64encode(content.encode()).decode(),
                "branch": branch,
            }
            if file_sha:
                body["sha"] = file_sha
            rr = await c.put(f"{API}/repos/{snap.full_name}/contents/{path}", json=body)
            rr.raise_for_status()

        lines = "\n".join(
            f"- {SEV_EMOJI[f.severity]} **{f.title}** (`{f.file}:{f.line}`): {f.fix_note or 'verified'}" for f in findings
        )
        notes = "\n".join(f"- {n}" for f in findings for n in f.meta.get("followups", []))
        pr_body = (
            "## RepoGuard fixes\n\nEach patch below was re-checked by the Verifier agent: the original check was run "
            "again on the patched file and the finding no longer appears.\n\n"
            f"{lines}\n\n"
            + (f"### Manual follow-up needed\n{notes}\n\n" if notes else "")
            + "> A human must review and merge this PR. RepoGuard never auto-merges. "
            "The Verifier confirms the flagged pattern is gone; run your build/tests before merging."
        )
        pr = await c.post(
            f"{API}/repos/{snap.full_name}/pulls",
            json={"title": f"RepoGuard: {len(findings)} verified fix(es)", "head": branch, "base": snap.ref, "body": pr_body},
        )
        pr.raise_for_status()
        return {"url": pr.json()["html_url"], "branch": branch}
