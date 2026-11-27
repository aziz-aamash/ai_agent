# RepoGuard

AI reviewer for GitHub repositories. It finds security risks and wasted code, explains each one in plain language, and opens a **verified** fix as a pull request that a human approves.
Built with **Google Gemini** + **Google Agent Development Kit (ADK)** for the Google AI Agentathon 2026.

```
backend/    Python · FastAPI · google-adk · detectors, agents, fix/verify, GitHub actions
frontend/   Next.js · TypeScript · Tailwind: scan form, live agent progress, scores, findings, diff, approve
test-repo/  Planted-flaw Express API (6 known flaws, all keys fake) used for recall testing
```

## Run it

```bash
# backend  (http://localhost:8000)
cd backend
python -m venv .venv && .venv/Scripts/activate      # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env                                # add GOOGLE_API_KEY to turn on Gemini
uvicorn app.main:app --port 8000 --reload --reload-dir app

# frontend (http://localhost:3000)
cd frontend
npm install
npm run dev
```

Without `GOOGLE_API_KEY` RepoGuard runs in **offline mode** (detectors + rule-based fixes only). With a key, the ADK agents triage every candidate, drop false alarms, explain in English / Urdu / Roman Urdu, find extra authorization issues, and write patches for anything without a rule-based fix.

## How a scan works

1. **Fetch.** The repository is read through the GitHub REST API (read-only). It is held in memory and dropped after 1 hour.
2. **Scan.** 11 fast detectors flag candidates (`backend/app/detectors.py`). Secret values are redacted immediately.
3. **Reason.** The orchestrator runs 4 Gemini ADK specialist agents **in parallel** (`secrets_agent`, `dependency_agent`, `code_review_agent`, `code_health_agent`). Each one calls `get_candidates()` and `read_file()` tools and returns verdicts as JSON. A model-only finding is kept only if its evidence is actually in the file. Exact rule matches (known key formats, committed `.env`, OSV advisories) cannot be dismissed by the model. Each specialist has its own model fallback (`GEMINI_MODEL` is a comma-separated list). If Gemini is busy, that specialist keeps its detector results and the scan never fails.
   **Review cache** (`backend/cache/`): Gemini's verdicts are stored per *file version*, so unchanged code gets exactly the same result on every scan and is never sent to the model again; only changed files are re-reviewed. OSV advisories are cached for 12 hours with retries, so a slow network can't make a vulnerable package disappear from one scan.
4. **Fix.** The Fixer uses a rule-based patch where one exists (secrets → env var, CORS, Dockerfile USER, dependency bump to an OSV-clean version, unused deps/imports, console.log, CI permissions). Otherwise the Gemini `fixer_agent` writes the patch.
5. **Verify.** The Verifier applies the patch in memory and **re-runs the same check**. Model-only findings are judged by `verifier_agent`. If the finding remains, the Fixer retries once with that feedback.
6. **Deliver.** A human approves → fix PR (branch `repoguard/fixes-*`) and/or GitHub issues. Nothing is auto-merged.

Scores: `max(0, 100 − (25·critical + 10·high + 4·medium + 1·low))`, one score for Security and one for Code Health.
Confidence: **high** = detector + Gemini agree (or exact deterministic rule) → eligible for "Fix all". **medium** = Gemini-only or heuristic → patch for review. **low** = heuristic that Gemini didn't confirm → listed, no patch.

## Demo script (planted-flaw repo)

1. Push `test-repo/` to a private GitHub repo (or use the **Local folder** tab with a *copy* of it, because applying fixes edits the folder).
2. Scan → 10 findings, Security 64 / Code Health 96.
3. **Fix all high-confidence** → open the missing-auth finding → **Generate & verify fix** → approve the fixes.
4. **Open fix pull request** (or apply to folder) → **Scan again** → Security 100 / Code Health 100, with before→after shown.

GitHub token (fine-grained PAT, for that repo only): *Contents* read for scanning. Add *Contents*, *Pull requests* and *Issues* read/write to open PRs and issues.

## API

| Method | Path | |
|---|---|---|
| GET | `/api/health` | mode (Gemini/offline) |
| POST | `/api/scans` | `{repo, ref?, token?, language: en\|ur\|roman_ur, source: github\|local, previous_scan_id?}` |
| GET | `/api/scans/{id}` | status, agent states, events, findings, scores, before-scores |
| POST | `/api/scans/{id}/findings/{fid}/fix` | Fixer → Verifier (→ retry) |
| POST | `/api/scans/{id}/autofix` | fix + verify every high-confidence finding |
| POST | `/api/scans/{id}/findings/{fid}/approve` | `{approved: bool}`: only verified fixes |
| POST | `/api/scans/{id}/pr` | open fix PR with approved fixes (local: write to folder) |
| POST | `/api/scans/{id}/issues` | `{finding_ids: [...]}` |

## Secrets

- **Detected:** committed `.env` files; Stripe, AWS, Google/Firebase, GitHub, OpenAI-style, Slack keys; private keys; database URLs with passwords; JWTs; any secret-named variable, quoted or unquoted (`password: hunter2xyz`, `API_KEY=abc123`).
- **Fixed per language:** JS/TS `process.env.X`, Python `os.environ["X"]`, PHP `getenv('X')`, Ruby `ENV.fetch("X")`, Java `System.getenv("X")`, Go `os.Getenv("X")`, Prisma `env("DATABASE_URL")`. Secrets in YAML/JSON/TOML/INI or browser-side HTML/Vue/Svelte are suggestions with manual steps, never rewritten into broken code.
- **Git history:** recent commits are checked (50 with a token, up to 10 without, only from spare GitHub API quota; local folders: last 100 via `git log`). A key removed from the code but still in an old commit is reported as **"still in git history"**. After rotating the key, **Mark key as rotated** stops RepoGuard reporting it.

## Limits (honest scope)

Static review only. JS/TS gets the deepest checks. Dependency checks cover npm `package.json`/`package-lock.json`. Up to 400 files of ≤200 KB are scanned. The Verifier confirms the flagged pattern is gone; it does not prove the app still builds, so run your tests before merging.
