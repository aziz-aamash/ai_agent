"""Rule-based fixers for well-understood findings. Each returns a patch
{path: new_content | None(delete)} built against the *current* working copy, plus
follow-up notes for the PR. Returns None when no safe automatic fix exists."""
from __future__ import annotations

import json
import re
from pathlib import PurePosixPath

from .detectors import CONSOLE, _vt, find_secrets, fixed_version, osv_query, secret_env_ref, short_hash, unused_import_names
from .schema import Finding

Files = dict[str, str]
Patch = dict[str, str | None]


def env_name(kind: str, line: str) -> str:
    m = re.search(r"(?:const|let|var)?\s*([A-Za-z_][\w]*)\s*[:=]", line)
    if m and len(m.group(1)) > 2:
        n = m.group(1)
        if not n.isupper():  # camelCase -> SNAKE_CASE
            n = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", n)
        n = re.sub(r"_+", "_", n.upper())
        if kind == "database_url" and n in ("URL", "URI", "DSN", "CONNECTION", "CONN", "DB"):
            return "DATABASE_URL"  # the conventional name, e.g. Prisma's env("DATABASE_URL")
        return n
    return {"stripe_key": "STRIPE_SECRET_KEY", "database_url": "DATABASE_URL", "openai_key": "OPENAI_API_KEY",
            "google_api_key": "GOOGLE_API_KEY", "aws_access_key": "AWS_ACCESS_KEY_ID", "github_token": "GITHUB_TOKEN"}.get(kind, "SECRET_VALUE")


def env_ref(path: str, name: str, text: str = "") -> str | None:
    return secret_env_ref(path, name, text)


def ensure_gitignore(files: Files, entries: list[str]) -> tuple[str, str]:
    gi = files.get(".gitignore", "")
    have = {l.strip() for l in gi.splitlines()}
    add = [e for e in entries if e not in have]
    if not add:
        return ".gitignore", gi
    sep = "" if not gi or gi.endswith("\n") else "\n"
    return ".gitignore", gi + sep + "\n".join(add) + "\n"


def fix_secret_leak(f: Finding, files: Files):
    text = files[f.file]
    lines = text.splitlines(keepends=True)
    target_fp = f.meta.get("fp", "")
    hit = next((h for h in find_secrets(text) if f"{h.kind}:{short_hash(h.value)}" == target_fp), None)
    if not hit:
        return None
    line = lines[hit.line - 1]
    name = env_name(hit.kind, line)
    ref = env_ref(f.file, name, text)
    if ref is None:  # config file / markup: no safe rewrite, the finding stays a suggestion
        return None
    # replace the quoted literal (including its quotes) with an env lookup
    q_start, q_end = hit.start, hit.end
    if q_start > 0 and line[q_start - 1] in "'\"`" and q_end < len(line) and line[q_end] == line[q_start - 1]:
        q_start, q_end = q_start - 1, q_end + 1
        new_line = line[:q_start] + ref + line[q_end:]
    else:  # secret is inside a larger string (e.g. URL) - replace the whole string literal
        new_line = re.sub(r"(['\"`])[^'\"`]*" + re.escape(hit.value) + r"[^'\"`]*\1", lambda _m: ref, line)
    if new_line == line:
        return None
    lines[hit.line - 1] = new_line
    f.meta["followups"] = [f"Rotate the exposed {hit.kind.replace('_', ' ')} now: it is still in git history. Then set {name} in your environment."]
    return {f.file: "".join(lines)}, f"Moved the {hit.kind.replace('_', ' ')} to environment variable {name}"


def fix_env_file(f: Finding, files: Files):
    gi_path, gi = ensure_gitignore(files, [".env", ".env.*", "!.env.example"])
    example = str(PurePosixPath(f.file).with_name(".env.example"))
    patch: Patch = {f.file: None, gi_path: gi}
    if example not in files:
        patch[example] = "".join(f"{k}=\n" for k in f.meta.get("keys", []))
    f.meta["followups"] = [f"Rotate every value that was in {f.file} ({', '.join(f.meta.get('keys', [])[:6])}). Deleting the file does not remove it from git history."]
    return patch, f"Removed {f.file}, added it to .gitignore and created an empty {PurePosixPath(example).name}"


def fix_vulnerable_dep(f: Finding, files: Files):
    fixed = f.meta.get("fixed")
    if not fixed:
        return None
    # a "fixed" version can itself have newer advisories: keep bumping until OSV reports it clean
    name = f.meta["package"]
    try:
        for _ in range(4):
            vulns = osv_query([(name, fixed)]).get((name, fixed))
            nxt = fixed_version(vulns, name, fixed) if vulns else None
            if not nxt or _vt(nxt) <= _vt(fixed):
                break
            fixed = nxt
    except Exception:
        pass  # OSV unreachable: the Verifier will catch a still-vulnerable version
    text = files[f.file]
    name, spec = f.meta["package"], f.meta["spec"]
    prefix = re.match(r"^[\^~>=]*", spec).group(0) or ""
    new_spec = f"{prefix if prefix in ('^', '~') else '^'}{fixed}"
    new = re.sub(rf'("{re.escape(name)}"\s*:\s*")[^"]+(")', rf"\g<1>{new_spec}\g<2>", text, count=1)
    if new == text:
        return None
    lock = str(PurePosixPath(f.file).with_name("package-lock.json"))
    f.meta["followups"] = [f"Run npm install to refresh the lockfile for {name}@{new_spec}."] if lock in files else []
    old_major, new_major = _vt(f.meta.get("version") or "0")[0], _vt(fixed)[0]
    if new_major != old_major:
        f.meta["followups"].append(
            f"{name} moves from major version {old_major} to {new_major} (no fix exists in {old_major}.x). "
            "Check its changelog for breaking changes and run your tests before merging.")
    return {f.file: new}, f"Bumped {name} from {spec} to {new_spec}"


def fix_wildcard_cors(f: Finding, files: Files):
    text = files[f.file]
    lines = text.splitlines(keepends=True)
    line = lines[f.line - 1]
    repl = "process.env.CORS_ORIGIN ? process.env.CORS_ORIGIN.split(',') : []"
    new = re.sub(r"""origin\s*:\s*['"]\*['"]""", f"origin: {repl}", line)
    if new == line:
        new = re.sub(r"cors\(\s*\)", f"cors({{ origin: {repl} }})", line)
    if new == line:
        new = re.sub(r"""(Access-Control-Allow-Origin['"]\s*,\s*)['"]\*['"]""", r"\1process.env.CORS_ORIGIN", line)
    if new == line:
        return None
    lines[f.line - 1] = new
    f.meta["followups"] = ["Set CORS_ORIGIN to your frontend URL(s), comma-separated."]
    return {f.file: "".join(lines)}, "Restricted CORS to origins listed in CORS_ORIGIN"


def fix_jwt_secret(f: Finding, files: Files):
    text = files[f.file]
    # the call may span several lines (secret on its own line), so match on the whole file,
    # taking the call that starts on the flagged line
    start = sum(len(l) for l in text.splitlines(keepends=True)[: max(0, f.line - 1)])
    rx = re.compile(r"""(jwt\.(?:sign|verify)\([^)]*?,\s*)['"][^'"]{3,}['"]""", re.S)
    m = rx.search(text, start)
    if not m or text.count("\n", start, m.start()) > 0:
        return None
    new = text[: m.start()] + m.group(1) + "process.env.JWT_SECRET" + text[m.end():]
    f.meta["followups"] = ["Set a long random JWT_SECRET in your environment. Existing tokens signed with the old secret should be invalidated."]
    return {f.file: new}, "Read the JWT secret from JWT_SECRET"


def fix_container_root(f: Finding, files: Files):
    text = files[f.file]
    node = re.search(r"(?im)^FROM\s+node", text)
    user = "node" if node else "appuser"
    add = "USER node\n" if node else "RUN addgroup --system app && adduser --system --ingroup app appuser\nUSER appuser\n"
    lines = text.rstrip("\n").splitlines()
    # put USER before the final CMD/ENTRYPOINT so build steps still run as root
    idx = next((i for i in range(len(lines) - 1, -1, -1) if re.match(r"(?i)^\s*(CMD|ENTRYPOINT)\b", lines[i])), len(lines))
    lines = [l for l in lines if not re.match(r"(?i)^\s*USER\s+(root|0)\s*$", l)]
    idx = min(idx, len(lines))
    lines.insert(idx, add.rstrip("\n"))
    return {f.file: "\n".join(lines) + "\n"}, f"Run the container as non-root user '{user}'"


def fix_ci_permissions(f: Finding, files: Files):
    text = files[f.file]
    if "write-all" in text:
        new = re.sub(r"permissions:\s*write-all", "permissions:\n  contents: read", text, count=1)
    else:
        m = re.search(r"(?m)^jobs:", text)
        if not m:
            return None
        new = text[: m.start()] + "permissions:\n  contents: read\n\n" + text[m.start():]
    return {f.file: new}, "Limited the workflow token to read-only contents"


def fix_unused_dep(f: Finding, files: Files):
    text = files[f.file]
    name = f.meta["package"]
    new = re.sub(rf'\n\s*"{re.escape(name)}"\s*:\s*"[^"]*"\s*,', "", text, count=1)
    if new == text:  # last entry in the object: remove it and the preceding comma
        new = re.sub(rf',(\s*)\n\s*"{re.escape(name)}"\s*:\s*"[^"]*"(\s*\n\s*\}})', r"\2", text, count=1)
    if new == text:
        return None
    json.loads(new)  # must stay valid JSON
    return {f.file: new}, f"Removed unused dependency {name}"


def fix_debug_code(f: Finding, files: Files):
    text = files[f.file]
    out, removed = [], 0
    for line in text.splitlines(keepends=True):
        s = line.strip()
        if CONSOLE.match(s) and s.count("(") == s.count(")") and s.rstrip(";").endswith(")"):
            removed += 1
            continue
        out.append(line)
    if not removed:
        return None
    return {f.file: "".join(out)}, f"Removed {removed} console.log call(s)"


def fix_commented_code(f: Finding, files: Files):
    lines = files[f.file].splitlines(keepends=True)
    s, e = f.meta["start"], f.meta["end"]
    return {f.file: "".join(lines[: s - 1] + lines[e:])}, f"Removed {e - s + 1} lines of commented-out code"


def fix_unused_import(f: Finding, files: Files):
    text = files[f.file]
    for ln, full, unused in unused_import_names(text):
        if sorted(unused) != sorted(f.meta["names"]):
            continue
        default = re.match(r"import\s+(\w+)", full)
        default = default.group(1) if default and not full.startswith("import {") else None
        named = re.search(r"\{([^}]*)\}", full)
        keep_named = [p.strip() for p in (named.group(1).split(",") if named else []) if p.strip() and p.strip().split(" as ")[-1].strip() not in unused]
        keep_default = default if default and default not in unused else None
        src = re.search(r"from\s+(['\"][^'\"]+['\"])", full).group(1)
        if not keep_default and not keep_named:
            new_line = ""
        else:
            parts = ([keep_default] if keep_default else []) + ([f"{{ {', '.join(keep_named)} }}"] if keep_named else [])
            new_line = f"import {', '.join(parts)} from {src};"
        new = text.replace(full + "\n", new_line + ("\n" if new_line else ""), 1) if full + "\n" in text else text.replace(full, new_line, 1)
        return {f.file: new}, f"Removed unused import {', '.join(unused)}"
    return None


def fix_missing_auth(f: Finding, files: Files):
    """Fallback: reuse an auth middleware the file already imports. Gemini (when enabled) is preferred,
    because it can also add the ownership check."""
    from .detectors import AUTH_HINT
    text = files[f.file]
    names = re.findall(r"(?:const|let|var)\s*\{?\s*([\w\s,]+?)\s*\}?\s*=\s*require\(|import\s*\{?\s*([\w\s,]+?)\s*\}?\s*from", text)
    idents = [n.strip() for grp in names for part in grp if part for n in part.split(",")]
    mw = next((n for n in idents if AUTH_HINT.search(n) and n not in ("jwt", "jsonwebtoken", "passport")), None)
    if not mw:
        return None
    lines = text.splitlines(keepends=True)
    line = lines[f.line - 1]
    new = re.sub(r"""(\b(?:router|app)\.\w+\(\s*(['"`])[^'"`]+\2\s*,\s*)""", rf"\1{mw}, ", line, count=1)
    if new == line:
        return None
    lines[f.line - 1] = new
    f.meta["followups"] = [f"{f.title.split(' has')[0]} now requires login. Also check that the record belongs to the caller (e.g. same user or branch) before changing it."]
    return {f.file: "".join(lines)}, f"Added the existing {mw} middleware to the route"


RULE_FIXERS = {
    "missing_authorization": fix_missing_auth,
    "secret_leak": fix_secret_leak,
    "env_file_committed": fix_env_file,
    "vulnerable_dependency": fix_vulnerable_dep,
    "wildcard_cors": fix_wildcard_cors,
    "hardcoded_jwt_secret": fix_jwt_secret,
    "container_root": fix_container_root,
    "ci_broad_permissions": fix_ci_permissions,
    "unused_dependency": fix_unused_dep,
    "debug_code": fix_debug_code,
    "commented_code": fix_commented_code,
    "unused_import": fix_unused_import,
}

# Report: duplicates, DB and React findings are suggestions only (no automatic patch).
SUGGESTION_ONLY = {"duplicate_code", "db_no_pagination", "db_n_plus_one", "react_inline_props"}
