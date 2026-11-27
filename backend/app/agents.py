"""Google ADK agents. Only used when GOOGLE_API_KEY is set; otherwise the pipeline
falls back to detector-only (offline) mode.

  repoguard_orchestrator (SequentialAgent)
    └─ specialists (ParallelAgent)
         ├─ secrets_agent      ├─ dependency_agent
         ├─ code_review_agent  └─ code_health_agent
  fixer_agent    (LlmAgent, structured output) - writes a patch
  verifier_agent (LlmAgent, structured output) - judges model-only findings after patching

Every piece of code the model sees passes through redact_text first."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import uuid
from typing import Any

from pydantic import BaseModel

from .redact import find_secrets, redact_text

APP = "repoguard"
DEFAULT_MODELS = "gemini-3.5-flash-lite,gemini-3.1-flash-lite,gemini-3.5-flash"
# errors that mean "this model is busy / gone, try the next one"
FALLBACK_ERRORS = ("503", "UNAVAILABLE", "429", "RESOURCE_EXHAUSTED", "404", "NOT_FOUND", "high demand", "overloaded")
ATTEMPT_TIMEOUT = float(os.getenv("GEMINI_ATTEMPT_TIMEOUT", "60"))  # seconds per model before falling back
SPECIALIST_DEADLINE = float(os.getenv("GEMINI_SPECIALIST_DEADLINE", "150"))  # total per specialist, all models
last_model_used: str | None = None


def _why(e: Exception) -> str:
    s = str(e)
    if isinstance(e, TimeoutError):
        return "is too slow right now"
    if "429" in s or "RESOURCE_EXHAUSTED" in s:
        return "hit its rate limit"
    if "404" in s or "NOT_FOUND" in s:
        return "is not available"
    return "is overloaded"


def models() -> list[str]:
    """GEMINI_MODEL may be a comma-separated list; models are tried in order."""
    return [m.strip() for m in os.getenv("GEMINI_MODEL", DEFAULT_MODELS).split(",") if m.strip()]


async def with_fallback(make, on_switch=None, timeout: float | None = None):
    """make(model) -> awaitable. Tries each configured model until one answers in time."""
    global last_model_used
    last_err: Exception | None = None
    for i, model in enumerate(models()):
        try:
            result = await asyncio.wait_for(make(model), timeout or ATTEMPT_TIMEOUT)
            last_model_used = model
            return result
        except Exception as e:
            if isinstance(e, asyncio.TimeoutError):
                e = TimeoutError(f"no answer within {timeout or ATTEMPT_TIMEOUT:.0f}s")
            elif not any(s in str(e) for s in FALLBACK_ERRORS):
                raise
            last_err = e
            if on_switch and i + 1 < len(models()):
                on_switch(f"{model} {_why(e)}; switching to {models()[i + 1]}")
            continue
    raise last_err or RuntimeError("no Gemini model configured")

# scan_id -> {"files": {...raw...}, "candidates": {agent: [dict]}}
CONTEXT: dict[str, dict] = {}


def enabled() -> bool:
    if os.getenv("GEMINI_API_KEY") and not os.getenv("GOOGLE_API_KEY"):
        os.environ["GOOGLE_API_KEY"] = os.environ["GEMINI_API_KEY"]
    return bool(os.getenv("GOOGLE_API_KEY"))


LANG = {"en": "plain English", "ur": "Urdu (Urdu script)", "roman_ur": "Roman Urdu"}

COMMON = """You are part of RepoGuard, a first-pass security and code-health reviewer for small teams.
Secret values in code are replaced by <REDACTED:kind> placeholders; never try to guess them.
Workflow:
1. Call get_candidates() to get the detector candidates assigned to you.
2. Call read_file(path, start_line, end_line) to read surrounding code when you need context.
3. For EACH candidate decide: is it a real problem in this context, or a false alarm?
   (e.g. test fixtures, example values, routes protected by middleware mounted elsewhere).
4. You may report additional problems in your area ONLY if you can quote the exact code line as evidence,
   and ONLY in the files listed in focus_files (the others were already reviewed).
Write every explanation for a non-expert in {language}: one or two short sentences, what is wrong and why it matters.
Return ONLY JSON, no prose, in this shape:
{{"verdicts":[{{"candidate_id":"c1","keep":true,"severity":"critical|high|medium|low","explanation":"...","impact":"..."}}],
 "new_findings":[{{"type":"snake_case","title":"...","severity":"...","file":"path","line":12,"evidence":"exact code line","explanation":"...","impact":"..."}}]}}
"""

SPECIALISTS = {
    "secrets_agent": "Your area: leaked secrets (API keys, tokens, database URLs, committed .env files). "
                     "Values are redacted, so judge by the key type, the file and how it is used. Test-mode keys still count: they "
                     "grant access to the test account and teach the habit. Only drop generic matches that are clearly placeholders. "
                     "Comments in the code are not proof that a value is fake. Do not add new findings unless clearly a credential.",
    "dependency_agent": "Your area: vulnerable dependencies reported by OSV.dev. Keep each one unless the package is clearly dev-only tooling "
                        "that never runs in production (then lower severity to low). Do not invent advisories.",
    "code_review_agent": "Your area: insecure code patterns, configuration/CI, and MISSING AUTHORIZATION. For each route candidate, read the "
                         "file and check whether auth middleware is applied (router.use, app.use with a prefix, wrapper functions) and whether "
                         "queries are scoped to the current user (e.g. where: { id, userId: req.user.id }). Also look through route/controller "
                         "files for update/delete handlers that do not check ownership and report them as new_findings with type missing_authorization.",
    "code_health_agent": "Your area: unused dependencies, unused imports, debug code, duplicate code, inefficient database queries "
                         "(N+1, missing select, no pagination) and React performance. Drop candidates that are framework entry points or "
                         "dynamically used. Severity for code health is usually low or medium.",
}


def _make_tools(agent_name: str):
    from google.adk.tools import ToolContext

    def get_candidates(tool_context: ToolContext) -> dict:
        """Returns the detector candidates assigned to this agent and the list of files in the repository."""
        ctx = CONTEXT[tool_context.state["scan_id"]]
        return {"candidates": ctx["candidates"].get(agent_name, []), "files": sorted(ctx["files"])[:300],
                "focus_files": ctx.get("focus", {}).get(agent_name, [])[:300]}

    def read_file(path: str, start_line: int, end_line: int, tool_context: ToolContext) -> dict:
        """Reads lines start_line..end_line (1-based, max 200 lines) of a repository file. Secrets are redacted."""
        ctx = CONTEXT[tool_context.state["scan_id"]]
        text = ctx["files"].get(path)
        if text is None:
            return {"error": f"file not found: {path}"}
        lines = redact_text(text).splitlines()
        start = max(1, int(start_line))
        end = min(len(lines), int(end_line), start + 199)
        return {"path": path, "content": "\n".join(f"{i}: {lines[i - 1]}" for i in range(start, end + 1))}

    return [get_candidates, read_file]


def build_specialist(name: str, language: str, model: str):
    from google.adk.agents import LlmAgent

    return LlmAgent(
        name=name, model=model,
        description=SPECIALISTS[name].split(".")[0],
        instruction=COMMON.format(language=LANG.get(language, "plain English")) + "\n" + SPECIALISTS[name]
        + "\nYour FINAL message must be the JSON object only.",
        tools=_make_tools(name),
        output_key=f"{name}_result",
    )


def build_orchestrator(language: str, model: str):
    from google.adk.agents import ParallelAgent, SequentialAgent

    specialists = [build_specialist(name, language, model) for name in SPECIALISTS]
    return SequentialAgent(
        name="repoguard_orchestrator",
        description="Plans the scan and runs the four specialist reviewers in parallel.",
        sub_agents=[ParallelAgent(name="specialists", sub_agents=specialists)],
    )


async def _run(agent, prompt: str, state: dict, on_event=None) -> dict:
    from google.adk.runners import Runner
    from google.adk.sessions import InMemorySessionService
    from google.genai import types

    svc = InMemorySessionService()
    sid = uuid.uuid4().hex
    await svc.create_session(app_name=APP, user_id="repoguard", session_id=sid, state=state)
    runner = Runner(agent=agent, app_name=APP, session_service=svc)
    msg = types.Content(role="user", parts=[types.Part(text=prompt)])
    async for event in runner.run_async(user_id="repoguard", session_id=sid, new_message=msg):
        if on_event:
            for call in event.get_function_calls() or []:
                on_event(event.author, f"calls {call.name}({_short_args(call.args)})")
            if event.is_final_response():
                on_event(event.author, "finished review")
    session = await svc.get_session(app_name=APP, user_id="repoguard", session_id=sid)
    return dict(session.state)


def _short_args(args: Any) -> str:
    if not args:
        return ""
    s = ", ".join(f"{k}={v}" for k, v in dict(args).items())
    return s[:80]


def parse_json(raw: Any) -> dict:
    if isinstance(raw, dict):
        return raw
    if not raw:
        return {}
    s = str(raw).strip()
    s = re.sub(r"^```(?:json)?\s*|\s*```$", "", s)
    try:
        return json.loads(s)
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", s, re.S)
        if m:
            try:
                return json.loads(m.group(0))
            except json.JSONDecodeError:
                pass
    return {}


async def run_specialists(scan_id: str, files: dict, candidates: dict, language: str, on_event=None,
                          focus: dict | None = None) -> dict[str, dict]:
    """Runs the four specialist agents concurrently. Each one has its own model fallback, so a busy
    or failing model only affects that specialist (it then keeps its detector results)."""
    CONTEXT[scan_id] = {"files": files, "candidates": candidates, "focus": focus or {}}
    note = on_event or (lambda *_: None)
    log = logging.getLogger("repoguard")

    async def one(name: str) -> tuple[str, dict]:
        # the code reviewer always runs (it hunts for missing authorization); others only with candidates
        if name not in candidates:  # nothing new for this specialist (the pipeline decides, using the cache)
            return name, {}
        prompt = "Review your candidates. Start by calling get_candidates(). End with the JSON object only."
        for attempt in range(2):
            try:
                state = await with_fallback(
                    lambda model: _run(build_specialist(name, language, model), prompt, {"scan_id": scan_id}, on_event),
                    on_switch=lambda msg: note(name, msg),
                )
            except Exception as e:
                log.warning("%s failed: %s", name, str(e)[:200])
                note(name, f"Gemini unavailable ({type(e).__name__}); keeping detector results")
                return name, {}
            raw = state.get(f"{name}_result")
            parsed = parse_json(raw)
            if parsed:
                return name, parsed
            log.warning("unparsable %s output: %r", name, redact_text(str(raw))[:200])
            if attempt == 0:
                note(name, "answer was not valid JSON; re-running this specialist")
        return name, {}

    async def bounded(name: str) -> tuple[str, dict]:
        try:
            return await asyncio.wait_for(one(name), SPECIALIST_DEADLINE)
        except asyncio.TimeoutError:
            note(name, f"Gemini took longer than {SPECIALIST_DEADLINE:.0f}s; keeping detector results")
            return name, {}

    try:
        return dict(await asyncio.gather(*(bounded(n) for n in SPECIALISTS)))
    finally:
        CONTEXT.pop(scan_id, None)


# ------------------------------------------------------------- Fixer / Verifier

class FixOutput(BaseModel):
    can_fix: bool
    patched_content: str
    summary: str


class VerifyOutput(BaseModel):
    resolved: bool
    reason: str


def redact_with_map(text: str) -> tuple[str, list[tuple[str, str]]]:
    hits = sorted(find_secrets(text), key=lambda h: (h.line, h.start))
    return redact_text(text), [(f"<REDACTED:{h.kind}>", h.value) for h in hits]


def unredact(text: str, mapping: list[tuple[str, str]]) -> str:
    for placeholder, value in mapping:
        text = text.replace(placeholder, value, 1)
    return text


async def gemini_fix(finding: dict, path: str, content: str, previous_attempt: str | None = None) -> tuple[str, str] | None:
    from google.adk.agents import LlmAgent

    red, mapping = redact_with_map(content)
    make_agent = lambda model: LlmAgent(  # noqa: E731
        name="fixer_agent", model=model, output_schema=FixOutput, output_key="fix",
        instruction=(
            "You are RepoGuard's Fixer. Write the SMALLEST safe change that resolves the finding. Keep style, imports and "
            "behaviour otherwise identical. Never invent secret values; keep <REDACTED:...> placeholders exactly as they are "
            "unless the fix is to replace them with an environment variable. Return the COMPLETE patched file in patched_content. "
            "If the fix is unsafe without more context, set can_fix=false."
        ),
    )
    prompt = f"Finding:\n{json.dumps(finding, indent=1)}\n\nFile {path}:\n```\n{red}\n```"
    if previous_attempt:
        prompt += f"\n\nYour previous patch did not resolve the finding. Verifier said: {previous_attempt}. Try again."
    state = await with_fallback(lambda model: _run(make_agent(model), prompt, {}))
    out = parse_json(state.get("fix"))
    if not out.get("can_fix") or not out.get("patched_content"):
        return None
    patched = unredact(out["patched_content"], mapping)
    if "<REDACTED:" in patched:  # model moved a placeholder around; refuse rather than corrupt the file
        return None
    return patched, out.get("summary", "Patch written by Gemini")


async def gemini_verify(finding: dict, path: str, patched: str) -> tuple[bool, str]:
    from google.adk.agents import LlmAgent

    make_agent = lambda model: LlmAgent(  # noqa: E731
        name="verifier_agent", model=model, output_schema=VerifyOutput, output_key="verify",
        instruction="You are RepoGuard's Verifier. Given a finding and the patched file, decide strictly whether the problem "
                    "described is resolved and the patch does not obviously break the code. Be skeptical.",
    )
    prompt = f"Finding:\n{json.dumps(finding, indent=1)}\n\nPatched {path}:\n```\n{redact_text(patched)}\n```"
    state = await with_fallback(lambda model: _run(make_agent(model), prompt, {}))
    out = parse_json(state.get("verify"))
    return bool(out.get("resolved")), out.get("reason", "")
