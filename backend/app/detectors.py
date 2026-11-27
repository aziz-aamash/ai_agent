"""Fast, code-based detectors. They flag *candidates*; Gemini triages them in context.
Every detector is pure: files in, findings out. The Verifier re-runs the same detector
on patched files, so detectors double as the verification check."""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PurePosixPath
from typing import Callable

import httpx

from .redact import find_secrets, redact_text
from .schema import Finding

Files = dict[str, str]

JS_EXT = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
# files that carry inline JavaScript (checked for insecure patterns and debug code)
MARKUP_EXT = (".html", ".htm", ".vue", ".svelte", ".astro")


def is_test(path: str) -> bool:
    p = path.lower()
    return any(s in p for s in ("test/", "tests/", "__tests__", ".test.", ".spec.", "fixtures/"))


def is_env_file(path: str) -> bool:
    base = PurePosixPath(path).name
    return base.startswith(".env") and not any(base.endswith(s) for s in (".example", ".sample", ".template", ".dist"))


def secret_env_ref(path: str, name: str, text: str = "") -> str | None:
    """How this file's language reads environment variable `name`. None means there is no safe
    automatic rewrite: config files (YAML, JSON, TOML, INI) cannot read env vars, and browser-side
    markup (HTML, Vue, Svelte) must not hold secrets at all, so those stay suggestions for a human."""
    ext = PurePosixPath(path).suffix.lower()
    if ext in JS_EXT:
        return f"process.env.{name}"
    if ext == ".py":
        return f'os.environ["{name}"]'
    if ext == ".php":
        return f"getenv('{name}')"
    if ext == ".rb":
        return f'ENV.fetch("{name}")'
    if ext == ".java":
        return f'System.getenv("{name}")'
    if ext == ".go" and '"os"' in text:  # only when the file already imports os
        return f'os.Getenv("{name}")'
    if ext == ".prisma":
        return f'env("{name}")'
    return None


def secret_manual_steps(path: str) -> str:
    ext = PurePosixPath(path).suffix.lower()
    if ext == ".go":
        return 'Replace the value with os.Getenv("NAME") (add import "os"), set it in your environment, then rotate the key.'
    if ext in MARKUP_EXT:
        return ("This file runs in the browser, where every visitor can read it. Remove the key from the frontend and call "
                "the service from your backend instead, then rotate the key.")
    return ("This config file cannot read environment variables itself. Remove the value, load it from an environment "
            "variable or your hosting platform's secret settings in the code that reads this file, then rotate the key.")


def line_of(text: str, idx: int) -> int:
    return text.count("\n", 0, idx) + 1


def get_line(text: str, n: int) -> str:
    lines = text.splitlines()
    return lines[n - 1].strip() if 0 < n <= len(lines) else ""


def ev(text: str, n: int) -> str:
    """Evidence is always taken from redacted text."""
    return redact_text(get_line(text, n)) or "(empty line)"


def short_hash(s: str) -> str:
    return hashlib.sha1(s.encode()).hexdigest()[:10]


# ---------------------------------------------------------------- Secrets agent

def detect_secrets(files: Files) -> list[Finding]:
    out: list[Finding] = []
    for path, text in files.items():
        if is_env_file(path):
            keys = [l.split("=", 1)[0].strip() for l in text.splitlines() if "=" in l and not l.strip().startswith("#")]
            out.append(Finding(
                category="security", type="env_file_committed", severity="high", confidence="high",
                title=f"Environment file {path} is committed to the repository",
                file=path, line=1,
                evidence=f"{path} defines: {', '.join(keys[:8]) or '(no keys)'} (values redacted)",
                explanation="A committed .env file exposes every secret in it to anyone who can read the repository, including its full git history.",
                impact="Anyone with read access can use these credentials.",
                meta={"fp": "file", "keys": keys},
            ))
            continue
        if path.endswith((".example", ".sample", ".md")):
            continue
        for h in find_secrets(text):
            live = "live" in h.value or h.kind in ("private_key", "aws_access_key", "database_url")
            out.append(Finding(
                category="security", type="secret_leak",
                severity="critical" if live and not is_test(path) else "high",
                confidence="high",
                title=f"Hardcoded secret ({h.kind}) in {path}",
                file=path, line=h.line, evidence=ev(text, h.line),
                explanation=f"A {h.kind.replace('_', ' ')} is written directly in source code. Anyone who can read the code, or its git history, can copy and use it.",
                impact="Credential theft and unauthorized use of the connected service.",
                meta={"fp": f"{h.kind}:{short_hash(h.value)}", "kind": h.kind,
                      **({} if secret_env_ref(path, "X", text) else {"followups": [secret_manual_steps(path)], "manual": True})},
            ))
    return out


def history_fp(kind: str, value: str) -> str:
    return f"hist:{kind}:{short_hash(value)}"


def detect_history(history: list[dict], files: Files, rotated: set[str]) -> list[Finding]:
    """Secrets that were committed in the past and are no longer in the current code.
    Removing a key from the code does not remove it from git history: only rotating the key makes it harmless."""
    current = {short_hash(h.value) for p, t in files.items() for h in find_secrets(t)}
    seen: dict[str, Finding] = {}
    for item in history:
        path, sha, date = item["path"], item["sha"], item.get("date", "")
        if path.endswith((".example", ".sample", ".template", ".md")) or is_test(path):
            continue
        for h in find_secrets(item["line"]):
            fp = history_fp(h.kind, h.value)
            if short_hash(h.value) in current or fp in rotated or fp in seen:
                continue  # still in the code (reported as a normal leak), already rotated, or already listed
            live = "live" in h.value or h.kind in ("private_key", "aws_access_key", "database_url")
            seen[fp] = Finding(
                category="security", type="secret_in_history", severity="critical" if live else "high", confidence="high",
                title=f"{h.kind.replace('_', ' ').capitalize()} still in git history ({path})",
                file=path, line=0,
                evidence=f"commit {sha[:7]}{' (' + date[:10] + ')' if date else ''}: {redact_text(item['line'].strip())[:200]}",
                explanation=("This secret is no longer in the code, but it is still stored in an old commit. Anyone who can read "
                             "the repository's history can copy it and use it. Deleting it from the code does not help: "
                             "only replacing (rotating) the key makes the old copy useless."),
                impact="Anyone with read access to the history can use this credential.",
                meta={"fp": fp, "kind": h.kind, "commit": sha, "manual": True, "rotatable": True, "followups": [
                    f"Rotate it: create a new {h.kind.replace('_', ' ')} at the provider, update your environment, and delete the old one.",
                    "Then click 'Mark key as rotated' so RepoGuard stops reporting it.",
                    "Optional: remove it from history with `git filter-repo` or BFG and force-push. Everyone must re-clone afterwards.",
                ]},
            )
    return list(seen.values())


# ------------------------------------------------------------- Dependency agent

OSV_SEV = {"CRITICAL": "high", "HIGH": "medium", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def parse_version(spec: str) -> str | None:
    m = re.search(r"(\d+\.\d+(?:\.\d+)?(?:[-+][\w.]+)?)", spec or "")
    return m.group(1) if m else None


def npm_deps(files: Files) -> list[tuple[str, str, str, str]]:
    """(manifest_path, name, spec, resolved_version)"""
    out = []
    for path, text in files.items():
        if PurePosixPath(path).name != "package.json" or "node_modules" in path:
            continue
        try:
            pkg = json.loads(text)
        except json.JSONDecodeError:
            continue
        lock = {}
        lock_path = str(PurePosixPath(path).with_name("package-lock.json"))
        if lock_path in files:
            try:
                lj = json.loads(files[lock_path])
                lock = {k.removeprefix("node_modules/"): v.get("version") for k, v in (lj.get("packages") or {}).items() if k}
            except json.JSONDecodeError:
                pass
        for section in ("dependencies", "devDependencies"):
            for name, spec in (pkg.get(section) or {}).items():
                spec_ver, lock_ver = parse_version(spec), lock.get(name)
                ver = lock_ver or spec_ver
                # package.json asks for a newer minimum than the lockfile holds (e.g. after a RepoGuard bump):
                # `npm install` will move to it, so judge the version package.json requires
                if lock_ver and spec_ver and _vt(spec_ver) > _vt(lock_ver):
                    ver = spec_ver
                if ver:
                    out.append((path, name, spec, ver))
    return out


OSV_TTL = 12 * 3600  # advisories per package@version are cached for 12 hours
_OSV_CACHE_PATH = Path(os.getenv("CACHE_DIR", Path(__file__).resolve().parent.parent / "cache")) / "osv_cache.json"
_osv_mem: dict | None = None


def _osv_cache() -> dict:
    global _osv_mem
    if _osv_mem is None:
        try:
            _osv_mem = json.loads(_OSV_CACHE_PATH.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            _osv_mem = {}
    return _osv_mem


def _osv_save():
    try:
        _OSV_CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        _OSV_CACHE_PATH.write_text(json.dumps(_osv_cache()), encoding="utf-8")
    except OSError:
        pass


def _with_retry(fn, tries: int = 3):
    for attempt in range(tries):
        try:
            return fn()
        except (httpx.HTTPError, ValueError):
            if attempt == tries - 1:
                raise
            time.sleep(1.5 * (attempt + 1))


def osv_query(deps: list[tuple[str, str]], ecosystem: str = "npm") -> dict[tuple[str, str], list[dict]]:
    """Known advisories per (package, version) from OSV.dev. Retries on network errors and caches
    results, so a slow or flaky connection cannot make a vulnerable package vanish from one scan."""
    if not deps:
        return {}
    cache, now = _osv_cache(), time.time()
    key = lambda n, v: f"{ecosystem}|{n}|{v}"  # noqa: E731
    todo = [(n, v) for n, v in deps if now - cache.get(key(n, v), {}).get("t", 0) > OSV_TTL]
    if todo:
        with httpx.Client(timeout=30) as c:
            def batch():
                r = c.post("https://api.osv.dev/v1/querybatch", json={"queries": [
                    {"package": {"name": n, "ecosystem": ecosystem}, "version": v} for n, v in todo]})
                r.raise_for_status()
                return r.json().get("results", [])
            results = _with_retry(batch)
            ids = {v["id"] for res in results for v in (res.get("vulns") or [])}

            def one(vid: str):
                def get():
                    d = c.get(f"https://api.osv.dev/v1/vulns/{vid}")
                    d.raise_for_status()
                    return d.json()
                return vid, _with_retry(get)

            with ThreadPoolExecutor(max_workers=10) as pool:
                details: dict[str, dict] = dict(pool.map(one, list(ids)[:120]))
        for (n, v), res in zip(todo, results):
            cache[key(n, v)] = {"t": now, "vulns": [details.get(x["id"], {"id": x["id"]}) for x in (res.get("vulns") or [])]}
        _osv_save()
    out = {}
    for n, v in deps:
        vulns = cache.get(key(n, v), {}).get("vulns") or []
        if vulns:
            out[(n, v)] = vulns
    return out


def fixed_version(vulns: list[dict], name: str, current: str | None = None) -> str | None:
    """Smallest version that fixes every advisory. For each advisory, use the fix for the range the
    current version is in (so express 4.x gets a 4.x fix, not a jump to 5.0 when a 4.x fix exists)."""
    best = None
    for v in vulns:
        candidates = []
        for aff in v.get("affected", []):
            if aff.get("package", {}).get("name") != name:
                continue
            for rng in aff.get("ranges", []):
                intro = "0"
                for e in rng.get("events", []):
                    if "introduced" in e:
                        intro = e["introduced"]
                    elif "fixed" in e:
                        in_range = current is None or _vt(intro) <= _vt(current) < _vt(e["fixed"])
                        candidates.append((0 if in_range else 1, _vt(e["fixed"]), e["fixed"]))
        if not candidates:
            continue
        in_range = [c for c in candidates if c[0] == 0]
        fix = min(in_range or candidates, key=lambda c: c[1])[2]
        if best is None or _vt(fix) > _vt(best):
            best = fix
    return best


def _vt(v: str) -> tuple:
    return tuple(int(x) if x.isdigit() else 0 for x in re.split(r"[.\-+]", v)[:3])


def detect_vulnerable_deps(files: Files) -> list[Finding]:
    deps = npm_deps(files)
    uniq = sorted({(n, v) for _, n, _, v in deps})
    vulns = osv_query(uniq)
    out = []
    for manifest, name, spec, ver in deps:
        vs = vulns.get((name, ver))
        if not vs:
            continue
        sevs = [OSV_SEV.get(str((v.get("database_specific") or {}).get("severity", "")).upper(), "medium") for v in vs]
        sev = min(sevs, key=lambda s: SEV_RANK[s])
        ids = [v.get("aliases", [None])[0] or v["id"] for v in vs] if vs else []
        fix = fixed_version(vs, name, ver)
        text = files[manifest]
        idx = text.find(f'"{name}"')
        line = line_of(text, idx) if idx >= 0 else 1
        out.append(Finding(
            category="security", type="vulnerable_dependency", severity=sev, confidence="high",
            title=f"{name}@{ver} has {len(vs)} known vulnerabilit{'y' if len(vs) == 1 else 'ies'}",
            file=manifest, line=line, evidence=get_line(text, line) or f'"{name}": "{spec}"',
            explanation=f"OSV.dev lists {', '.join(sorted(set(i for i in ids if i))[:5])} for this version. "
                        f"Severity is lowered one level because RepoGuard cannot tell whether the vulnerable function is actually used.",
            impact="Known, published exploits may apply to this application.",
            meta={"fp": name, "package": name, "version": ver, "spec": spec, "fixed": fix, "advisories": ids[:10]},
        ))
    return out


# ------------------------------------------------------------ Code review agent

INSECURE_RULES: list[tuple[str, str, str, str, str, str]] = [
    # (regex, type, severity, title, explanation, impact)
    (r"\beval\s*\(", "insecure_eval", "high", "Use of eval()",
     "eval runs any string as code. If any part of that string comes from a user, they can run their own code on your server.", "Remote code execution"),
    (r"\bnew\s+Function\s*\(", "insecure_eval", "high", "Use of new Function()",
     "new Function compiles a string into code, which is as dangerous as eval.", "Remote code execution"),
    (r"""\.(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(\s*(?:`[^`]*\$\{|['"][^'"]*['"]\s*\+)""", "sql_injection", "high",
     "SQL query built from strings",
     "The SQL text is built by joining strings, so user input can change the query itself (SQL injection). Use parameterized queries.", "Data theft or deletion"),
    (r"dangerouslySetInnerHTML", "xss_dangerous_html", "medium", "dangerouslySetInnerHTML used",
     "Raw HTML is inserted into the page. If it contains user content, an attacker can inject scripts (XSS).", "Account takeover via cross-site scripting"),
    (r"""cors\(\s*\{[^}]*origin\s*:\s*['"]\*['"]""", "wildcard_cors", "medium", "Wildcard CORS origin",
     "Any website can call this API from a visitor's browser. Limit origins to your own frontend.", "Other sites can read API responses"),
    (r"""cors\(\s*\)""", "wildcard_cors", "medium", "CORS enabled for every origin",
     "cors() with no options allows every origin. Limit origins to your own frontend.", "Other sites can read API responses"),
    (r"""Access-Control-Allow-Origin['"]\s*,\s*['"]\*""", "wildcard_cors", "medium", "Wildcard CORS header",
     "The header allows any website to read responses.", "Other sites can read API responses"),
    (r"""jwt\.(?:sign|verify)\([^)]*,\s*['"][^'"]{3,}['"]""", "hardcoded_jwt_secret", "high", "Hardcoded JWT secret",
     "The JWT signing secret is in the code, so anyone who reads it can forge login tokens for any user.", "Authentication bypass"),
    (r"subprocess\.\w+\([^)]*shell\s*=\s*True", "command_injection", "high", "subprocess with shell=True",
     "Running a shell command built from input lets attackers run their own commands.", "Remote code execution"),
]


def detect_insecure_patterns(files: Files) -> list[Finding]:
    out = []
    for path, text in files.items():
        if not path.endswith(JS_EXT + MARKUP_EXT + (".py",)) or is_test(path):
            continue
        for rx, typ, sev, title, expl, impact in INSECURE_RULES:
            for m in re.finditer(rx, text):
                ln = line_of(text, m.start())
                out.append(Finding(
                    category="security", type=typ, severity=sev, confidence="high",
                    title=f"{title} in {path}", file=path, line=ln, evidence=ev(text, ln),
                    explanation=expl, impact=impact,
                    meta={"fp": f"{typ}:{short_hash(get_line(text, ln))}"},
                ))
    return out


AUTH_HINT = re.compile(r"(?i)auth|protect|verify|require(?:user|login|role|admin)|isloggedin|ensure|guard|checkrole|authorize|isadmin|restrict|role|owner|passport|jwt|session|permission|can[A-Z]")
ROUTE = re.compile(r"""\b(router|app)\.(post|put|patch|delete)\(\s*(['"`])([^'"`]+)\3\s*,([^\n]*)""")


def detect_missing_auth(files: Files) -> list[Finding]:
    out = []
    for path, text in files.items():
        if not path.endswith(JS_EXT) or is_test(path):
            continue
        # router-wide middleware: router.use(auth) / app.use(requireAuth)
        global_auth = [m.start() for m in re.finditer(r"\b(?:router|app)\.use\(\s*([^)'\"`]*)\)", text) if AUTH_HINT.search(m.group(1) or "")]
        for m in ROUTE.finditer(text):
            if any(g < m.start() for g in global_auth):
                continue
            args = m.group(5)
            # middlewares sit between the path and the handler
            middle = args.split("async")[0].split("(req")[0].split("function")[0]
            if AUTH_HINT.search(middle):
                continue
            method, route = m.group(2).upper(), m.group(4)
            if any(p in route for p in ("/login", "/register", "/signup", "/auth", "/webhook", "/forgot", "/reset")):
                continue
            ln = line_of(text, m.start())
            out.append(Finding(
                category="security", type="missing_authorization",
                severity="high" if method == "DELETE" else "medium", confidence="medium",
                title=f"{method} {route} has no authorization check",
                file=path, line=ln, evidence=ev(text, ln),
                explanation=f"This {method} route has no authentication or authorization middleware, so any caller can trigger it, and nothing checks that the record belongs to them.",
                impact="Unauthorized changes or data loss" if method != "DELETE" else "Anyone can delete records that belong to other users",
                meta={"fp": f"{method} {route}", "method": method, "route": route},
            ))
    return out


def detect_config(files: Files) -> list[Finding]:
    out = []
    for path, text in files.items():
        name = PurePosixPath(path).name
        if name.startswith("Dockerfile"):
            users = re.findall(r"(?im)^\s*USER\s+(\S+)", text)
            if not users or users[-1] in ("root", "0"):
                out.append(Finding(
                    category="security", type="container_root", severity="medium", confidence="high",
                    title=f"Container in {path} runs as root", file=path,
                    line=len(text.splitlines()) or 1,
                    evidence=f"USER {users[-1]}" if users else "No USER instruction in Dockerfile",
                    explanation="Without a USER line, the app runs as root inside the container. If the app is compromised, the attacker gets root.",
                    impact="Easier container escape and privilege escalation",
                    meta={"fp": "root"},
                ))
        if path.startswith(".github/workflows/") and path.endswith((".yml", ".yaml")):
            if re.search(r"(?m)^\s*permissions:\s*write-all", text):
                ln = line_of(text, re.search(r"permissions:\s*write-all", text).start())
                out.append(Finding(
                    category="security", type="ci_broad_permissions", severity="medium", confidence="high",
                    title=f"Workflow {path} grants write-all permissions", file=path, line=ln, evidence=ev(text, ln),
                    explanation="Every job gets write access to the repository. A compromised action could push code or tamper with releases.",
                    impact="Supply-chain compromise through CI", meta={"fp": "write-all"},
                ))
            elif not re.search(r"(?m)^permissions:", text):
                out.append(Finding(
                    category="security", type="ci_broad_permissions", severity="low", confidence="high",
                    title=f"Workflow {path} has no permissions block", file=path, line=1, evidence=ev(text, 1),
                    explanation="Without a top-level permissions block the GITHUB_TOKEN may get broad default permissions.",
                    impact="More access than the workflow needs", meta={"fp": "no-permissions"},
                ))
        if name in ("docker-compose.yml", "docker-compose.yaml") and re.search(r"privileged:\s*true", text):
            ln = line_of(text, re.search(r"privileged:\s*true", text).start())
            out.append(Finding(
                category="security", type="container_privileged", severity="high", confidence="high",
                title=f"Privileged container in {path}", file=path, line=ln, evidence=ev(text, ln),
                explanation="A privileged container has almost full access to the host machine.",
                impact="Host compromise", meta={"fp": "privileged"},
            ))
    return out


# ----------------------------------------------------------- Code health agent

TOOLING = re.compile(r"^(@types/|eslint|prettier|typescript$|ts-node|nodemon|jest|vitest|mocha|chai|husky|lint-staged|tailwindcss|postcss|autoprefixer|next$|react-dom$|react-scripts|vite|webpack|babel|@babel/|dotenv-cli|concurrently|cross-env|rimraf|sharp$|@next/|eslint-)")


def detect_unused_deps(files: Files) -> list[Finding]:
    code = "\n".join(t for p, t in files.items() if p.endswith(JS_EXT) or p.endswith((".json", ".yml", ".yaml")) and "package" not in p)
    out = []
    for path, text in files.items():
        if PurePosixPath(path).name != "package.json":
            continue
        try:
            pkg = json.loads(text)
        except json.JSONDecodeError:
            continue
        scripts = " ".join((pkg.get("scripts") or {}).values())
        for name in (pkg.get("dependencies") or {}):
            if TOOLING.match(name) or name in scripts:
                continue
            esc = re.escape(name)
            if re.search(rf"""(?:from\s+|require\(\s*|import\(\s*|import\s+)['"`]{esc}(?:/[^'"`]*)?['"`]""", code):
                continue
            idx = text.find(f'"{name}"')
            ln = line_of(text, idx)
            out.append(Finding(
                category="code_health", type="unused_dependency", severity="low", confidence="high",
                title=f"Unused dependency: {name}", file=path, line=ln, evidence=get_line(text, ln),
                explanation=f"'{name}' is listed in dependencies but never imported in the scanned code. It adds install time, bundle size and attack surface.",
                impact="Larger installs and more packages to keep patched",
                meta={"fp": name, "package": name},
            ))
    return out


CONSOLE = re.compile(r"\bconsole\.(?:log|debug)\s*\(")


def detect_debug_code(files: Files) -> list[Finding]:
    out = []
    for path, text in files.items():
        if not path.endswith(JS_EXT + MARKUP_EXT) or is_test(path) or "/scripts/" in f"/{path}" or path.startswith(("bin/", "cli")):
            continue
        hits = [line_of(text, m.start()) for m in CONSOLE.finditer(text)]
        if hits:
            out.append(Finding(
                category="code_health", type="debug_code", severity="low", confidence="high",
                title=f"{len(hits)} console.log call(s) left in {path}", file=path, line=hits[0],
                evidence=ev(text, hits[0]) + (f"  (+{len(hits) - 1} more)" if len(hits) > 1 else ""),
                explanation="Leftover debug logging clutters production logs and can leak request data or user details.",
                impact="Noisy logs, possible data exposure", meta={"fp": "console", "count": len(hits)},
            ))
        # commented-out code: 3+ consecutive // lines that look like code
        lines = text.splitlines()
        i = 0
        while i < len(lines):
            j = i
            while j < len(lines) and re.match(r"^\s*//.*[;{}()]\s*$", lines[j]):
                j += 1
            if j - i >= 3:
                out.append(Finding(
                    category="code_health", type="commented_code", severity="low", confidence="high",
                    title=f"Commented-out code block in {path}", file=path, line=i + 1,
                    evidence=redact_text(lines[i].strip()) + f"  ({j - i} lines)",
                    explanation="Commented-out code is dead weight; git history already keeps old versions.",
                    impact="Harder to read and maintain", meta={"fp": f"cc:{short_hash(chr(10).join(lines[i:j]))}", "start": i + 1, "end": j},
                ))
            i = max(j, i + 1)
    return out


IMPORT = re.compile(r"""^import\s+(?:(\w+)\s*,?\s*)?(?:\{([^}]*)\})?\s*from\s+['"][^'"]+['"];?\s*$""", re.M)


def unused_import_names(text: str) -> list[tuple[int, str, list[str]]]:
    """[(line, full_line, unused_names)]"""
    res = []
    for m in IMPORT.finditer(text):
        names = []
        if m.group(1):
            names.append(m.group(1))
        if m.group(2):
            for part in m.group(2).split(","):
                part = part.strip().removeprefix("type ").strip()
                if part:
                    names.append(part.split(" as ")[-1].strip())
        rest = text[: m.start()] + text[m.end():]
        unused = [n for n in names if not re.search(rf"\b{re.escape(n)}\b", rest)]
        if unused:
            res.append((line_of(text, m.start()), m.group(0), unused))
    return res


def detect_unused_imports(files: Files) -> list[Finding]:
    out = []
    for path, text in files.items():
        if not path.endswith(JS_EXT):
            continue
        for ln, _, unused in unused_import_names(text):
            out.append(Finding(
                category="code_health", type="unused_import", severity="low", confidence="high",
                title=f"Unused import {', '.join(unused)} in {path}", file=path, line=ln, evidence=ev(text, ln),
                explanation="This import is never used in the file.", impact="Dead code, slightly larger bundles",
                meta={"fp": ",".join(sorted(unused)), "names": unused},
            ))
    return out


FUNC = re.compile(r"(?:function\s+(\w+)\s*\([^)]*\)|(?:const|let)\s+(\w+)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>)\s*\{")


def detect_duplicates(files: Files) -> list[Finding]:
    seen: dict[str, tuple[str, str, int]] = {}
    out = []
    for path, text in sorted(files.items()):
        if not path.endswith(JS_EXT) or is_test(path):
            continue
        for m in FUNC.finditer(text):
            start = m.end() - 1
            depth, i = 0, start
            while i < len(text):
                depth += {"{": 1, "}": -1}.get(text[i], 0)
                if depth == 0:
                    break
                i += 1
            body = text[start:i + 1]
            if body.count("\n") < 5:
                continue
            norm = re.sub(r"\s+|//[^\n]*", "", body)
            h = short_hash(norm)
            name = m.group(1) or m.group(2)
            ln = line_of(text, m.start())
            if h in seen and seen[h][0] != f"{path}:{name}":
                p0, n0, l0 = seen[h]
                out.append(Finding(
                    category="code_health", type="duplicate_code", severity="low", confidence="high",
                    title=f"{name} in {path} duplicates {n0.split(':')[-1]} in {p0}", file=path, line=ln, evidence=ev(text, ln),
                    explanation=f"The body of this function is identical to {p0}:{l0}. Move it to a shared helper so a fix in one place fixes both.",
                    impact="Bugs fixed in one copy stay in the other", meta={"fp": h},
                ))
            else:
                seen[h] = (path, f"{path}:{name}", ln)
    return out


def detect_db(files: Files) -> list[Finding]:
    out = []
    for path, text in files.items():
        if not path.endswith(JS_EXT) or is_test(path):
            continue
        for m in re.finditer(r"\bprisma\.(\w+)\.findMany\(\s*(\{)?", text):
            # look ahead to the end of the call arguments for take:
            seg = text[m.end(): m.end() + 400]
            if "take" not in seg.split(")")[0] and "take" not in seg[:200]:
                ln = line_of(text, m.start())
                out.append(Finding(
                    category="code_health", type="db_no_pagination", severity="low", confidence="medium",
                    title=f"findMany on {m.group(1)} without pagination", file=path, line=ln, evidence=ev(text, ln),
                    explanation="This query loads every row. As the table grows, the response gets slow and memory-heavy. Add take/skip or cursor pagination.",
                    impact="Slow pages and high memory as data grows", meta={"fp": f"page:{m.group(1)}:{short_hash(get_line(text, ln))}"},
                ))
        for m in re.finditer(r"(?:for\s*\([^)]*\)|\.map\(\s*async[^{]*|\.forEach\(\s*async[^{]*)\{[^}]{0,300}?await\s+(?:prisma|db|\w+Model|\w+\.find)", text, re.S):
            ln = line_of(text, m.start())
            out.append(Finding(
                category="code_health", type="db_n_plus_one", severity="medium", confidence="medium",
                title=f"Database query inside a loop (N+1) in {path}", file=path, line=ln, evidence=ev(text, ln),
                explanation="A query runs once per item in a loop. Fetch everything in one query (include / where in) instead.",
                impact="One request triggers many database round-trips", meta={"fp": f"n1:{short_hash(get_line(text, ln))}"},
            ))
    return out


def detect_react_perf(files: Files) -> list[Finding]:
    out = []
    for path, text in files.items():
        if not path.endswith((".jsx", ".tsx")):
            continue
        hits = [line_of(text, m.start()) for m in re.finditer(r"\w+=\{\{", text)]
        if len(hits) >= 3:
            out.append(Finding(
                category="code_health", type="react_inline_props", severity="low", confidence="medium",
                title=f"{len(hits)} inline object props in {path}", file=path, line=hits[0], evidence=ev(text, hits[0]),
                explanation="Inline objects create a new value on every render, which defeats React.memo and can cause extra re-renders. Hoist constants or use useMemo.",
                impact="Extra re-renders", meta={"fp": "inline"},
            ))
    return out


# ------------------------------------------------------------------- registry

DETECTORS: dict[str, Callable[[Files], list[Finding]]] = {
    "secrets": detect_secrets,
    "dependencies": detect_vulnerable_deps,
    "insecure_patterns": detect_insecure_patterns,
    "missing_auth": detect_missing_auth,
    "config": detect_config,
    "unused_deps": detect_unused_deps,
    "debug_code": detect_debug_code,
    "unused_imports": detect_unused_imports,
    "duplicates": detect_duplicates,
    "database": detect_db,
    "react_perf": detect_react_perf,
}

# which specialist agent owns which detectors
AGENT_DETECTORS = {
    "secrets_agent": ["secrets"],
    "dependency_agent": ["dependencies"],
    "code_review_agent": ["insecure_patterns", "missing_auth", "config"],
    "code_health_agent": ["unused_deps", "debug_code", "unused_imports", "duplicates", "database", "react_perf"],
}

TYPE_TO_DETECTOR = {
    "env_file_committed": "secrets", "secret_leak": "secrets",
    "vulnerable_dependency": "dependencies",
    "insecure_eval": "insecure_patterns", "sql_injection": "insecure_patterns", "xss_dangerous_html": "insecure_patterns",
    "wildcard_cors": "insecure_patterns", "hardcoded_jwt_secret": "insecure_patterns", "command_injection": "insecure_patterns",
    "missing_authorization": "missing_auth",
    "container_root": "config", "ci_broad_permissions": "config", "container_privileged": "config",
    "unused_dependency": "unused_deps", "debug_code": "debug_code", "commented_code": "debug_code",
    "unused_import": "unused_imports", "duplicate_code": "duplicates",
    "db_no_pagination": "database", "db_n_plus_one": "database", "react_inline_props": "react_perf",
}
