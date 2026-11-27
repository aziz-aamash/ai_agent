"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import AgentPipeline from "@/components/AgentPipeline";
import FindingRow, { SEV_STYLE } from "@/components/FindingRow";
import FixProgress from "@/components/FixProgress";
import ScoreGauge from "@/components/ScoreGauge";
import {
  Alert, Branch, CheckAll, External, Folder, Github, Globe, Info, Issue, Key, Lock,
  PullRequest, Refresh, Shield, Sparkles, Spinner, Wand,
} from "@/components/Icons";
import { api, type Health, type Scan, type Severity } from "@/lib/api";

type Filter = "all" | "security" | "code_health";
const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

export default function Home() {
  const [health, setHealth] = useState<Health | null>(null);
  const [healthErr, setHealthErr] = useState(false);
  const [source, setSource] = useState<"github" | "local">("github");
  const [repo, setRepo] = useState("");
  const [ref, setRef] = useState("");
  const [token, setToken] = useState("");
  const [language, setLanguage] = useState("en");
  const [showHelp, setShowHelp] = useState(false);
  const [prToken, setPrToken] = useState("");
  const [scan, setScan] = useState<Scan | null>(null);
  const [scanId, setScanId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [filter, setFilter] = useState<Filter>("all");
  const [sevFilter, setSevFilter] = useState<Severity | "all">("all");
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const timer = useRef<ReturnType<typeof setInterval> | null>(null);
  const resultsRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    api.health().then(setHealth).catch(() => setHealthErr(true));
  }, []);

  const poll = useCallback((id: string) => {
    if (timer.current) clearInterval(timer.current);
    const tick = async () => {
      try {
        const s = await api.scan(id);
        setScan(s);
        if ((s.status === "done" || s.status === "error") && !s.fixing) {
          if (timer.current) clearInterval(timer.current);
        }
      } catch (e) {
        const msg = (e as Error).message;
        if (msg === "Scan not found") {
          // the server restarted (scans live in memory only): forget the stale link
          const url = new URL(window.location.href);
          url.searchParams.delete("scan");
          window.history.replaceState(null, "", url);
          setScanId(null);
          setError("That scan is no longer available (the server was restarted). Please scan again.");
        } else {
          setError(msg);
        }
        if (timer.current) clearInterval(timer.current);
      }
    };
    tick();
    timer.current = setInterval(tick, 800);
  }, []);

  useEffect(() => () => { if (timer.current) clearInterval(timer.current); }, []);

  // keep the scan in the URL, so a page refresh (or a shared link on this machine) reopens it
  useEffect(() => {
    const id = new URLSearchParams(window.location.search).get("scan");
    if (id) { setScanId(id); poll(id); }
  }, [poll]);
  useEffect(() => {
    if (!scanId) return;
    const url = new URL(window.location.href);
    url.searchParams.set("scan", scanId);
    window.history.replaceState(null, "", url);
  }, [scanId]);

  async function start(opts?: { ref?: string | null; previous?: string }) {
    setError(null);
    setSelected(new Set());
    setSevFilter("all");
    try {
      const { id } = await api.startScan({
        repo: repo.trim(), ref: (opts?.ref ?? ref.trim()) || null, token: token.trim() || undefined,
        language, source, previous_scan_id: opts?.previous,
      });
      setScanId(id);
      setScan(null);
      poll(id);
      setTimeout(() => resultsRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }), 150);
    } catch (e) {
      setError((e as Error).message);
    }
  }

  async function act(key: string, fn: () => Promise<Scan>) {
    setBusy(key);
    setError(null);
    try {
      setScan(await fn());
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(null);
    }
  }

  // fixing runs on the server; start it, then follow progress by polling
  async function startFix(key: string, fn: () => Promise<Scan>) {
    setBusy(key);
    setError(null);
    try {
      const s = await fn();
      setScan(s);
      poll(s.id);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(null);
    }
  }

  const running = !!scan && !["done", "error"].includes(scan.status);
  const fixing = scan?.fixing || null;
  const locked = !!busy || !!fixing; // no other actions while the Fixer/Verifier are working
  const done = scan?.status === "done";
  const all = scan?.findings || [];
  const findings = all.filter((f) => (filter === "all" || f.category === filter) && (sevFilter === "all" || f.severity === sevFilter));
  const approved = all.filter((f) => f.fix_status === "approved").length;
  const verified = all.filter((f) => f.fix_status === "verified").length;
  const needsToken = scan?.source === "github" && !scan.can_write;
  const prBlocked = approved === 0
    ? verified > 0
      ? `Approve fixes first: ${verified} verified fix${verified === 1 ? " is" : "es are"} waiting for your approval.`
      : "Click Fix on a finding (or tick several and use Fix selected). Verified fixes can then be approved for the pull request."
    : needsToken
      ? "Opening a pull request needs a GitHub token with write access to this repository. Paste it here; your approvals are kept."
      : null;
  const eligible = all.filter((f) => f.auto_fix_eligible && !["verified", "approved"].includes(f.fix_status)).length;
  const canFix = (f: (typeof all)[number]) => f.fixable && (f.fix_status === "none" || f.fix_status === "failed");
  const fixableIds = all.filter(canFix).map((f) => f.id);
  const selectedFixable = all.filter((f) => selected.has(f.id) && canFix(f)).map((f) => f.id);
  const issueFor = (fid: string) => scan?.issues.find((i) => i.finding_id === fid)?.url;
  const count = (k: Filter) => (k === "all" ? all.length : all.filter((f) => f.category === k).length);

  return (
    <main className="mx-auto max-w-6xl px-4 pb-16 sm:px-6">
      {/* header */}
      <header className="flex flex-wrap items-center gap-3 py-6">
        <div className="flex items-center gap-2.5">
          <span className="grid h-10 w-10 place-items-center rounded-xl bg-gradient-to-br from-sky-500 to-violet-600 text-white shadow-lg shadow-sky-500/25">
            <Shield size={22} />
          </span>
          <div>
            <div className="text-lg font-bold leading-tight tracking-tight text-white">RepoGuard</div>
            <div className="text-[11px] text-slate-400">AI security &amp; code-health reviewer</div>
          </div>
        </div>
        <div className="ml-auto flex items-center gap-2 text-xs">
          {healthErr && <span className="chip !border-rose-500/40 !text-rose-300"><Alert size={12} />Backend not reachable</span>}
          {health && (
            <span className={`chip ${health.gemini ? "!border-violet-500/40 !text-violet-200" : ""}`}>
              <span className={`h-1.5 w-1.5 rounded-full ${health.gemini ? "bg-emerald-400" : "bg-slate-500"}`} />
              {health.gemini ? <>Gemini · <span className="mono">{health.model}</span></> : "Offline mode"}
            </span>
          )}
          <span className="chip hidden sm:inline-flex"><Sparkles size={12} />Google ADK</span>
        </div>
      </header>

      {/* hero + scan form */}
      <section className="pt-4 pb-8 text-center">
        <h1 className="mx-auto max-w-3xl text-3xl font-bold tracking-tight text-white sm:text-5xl">
          Ship code that&apos;s <span className="gradient-text">actually been reviewed</span>
        </h1>
        <p className="mx-auto mt-4 max-w-2xl text-slate-400 sm:text-lg">
          Gemini agents find leaked secrets, missing authorization, vulnerable packages and wasted code,
          explain each one in plain language, and open a verified fix as a pull request you approve.
        </p>
        <div className="mt-5 flex flex-wrap justify-center gap-2 text-xs">
          <span className="chip"><Lock size={12} />Read-only scan</span>
          <span className="chip"><Key size={12} />Secrets redacted before AI</span>
          <span className="chip"><CheckAll size={12} />Every fix re-verified</span>
          <span className="chip"><PullRequest size={12} />A human always merges</span>
        </div>
      </section>

      <section className="card mx-auto mb-8 max-w-4xl p-5 sm:p-6">
        <div className="mb-4 inline-flex rounded-xl border border-white/10 bg-black/30 p-1 text-sm">
          {(["github", "local"] as const).map((s) => (
            <button key={s} onClick={() => setSource(s)} disabled={s === "local" && health?.local_scan === false}
              className={`flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 font-medium transition ${source === s ? "bg-slate-700 text-white shadow" : "text-slate-400 hover:text-slate-200"} disabled:opacity-40`}>
              {s === "github" ? <><Github size={15} />GitHub repository</> : <><Folder size={15} />Local folder</>}
            </button>
          ))}
        </div>

        <form onSubmit={(e) => { e.preventDefault(); start(); }}>
          <div className="flex flex-col gap-3 sm:flex-row">
            <div className="relative flex-1">
              <span className="pointer-events-none absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-500">
                {source === "github" ? <Github size={18} /> : <Folder size={18} />}
              </span>
              <input value={repo} onChange={(e) => setRepo(e.target.value)} required
                placeholder={source === "github" ? "owner/repo or https://github.com/owner/repo" : "E:\\path\\to\\project"}
                className="field mono !py-3 !pl-11 !text-[15px]" />
            </div>
            <button type="submit" disabled={running} className="btn btn-primary !px-7 !py-3 !text-[15px]">
              {running ? <><Spinner />Scanning…</> : <><Shield size={18} />Scan repository</>}
            </button>
          </div>

          <div className="mt-3 grid gap-3 sm:grid-cols-[1fr_1.4fr_auto]">
            <label className="relative">
              <span className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-500"><Branch size={15} /></span>
              <input value={ref} onChange={(e) => setRef(e.target.value)} placeholder="Branch (default)" disabled={source === "local"}
                className="field mono !pl-9" aria-label="Branch" />
            </label>
            <label className="relative">
              <span className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-500"><Key size={15} /></span>
              <input value={token} onChange={(e) => setToken(e.target.value)} type="password" autoComplete="off" disabled={source === "local"}
                placeholder={health?.server_token ? "GitHub token (server has one)" : "GitHub token (optional, needed for PRs)"}
                className="field mono !pl-9" aria-label="GitHub token" />
            </label>
            <label className="relative">
              <span className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-500"><Globe size={15} /></span>
              <select value={language} onChange={(e) => setLanguage(e.target.value)} title="Explanation language (Gemini mode)"
                className="field !pl-9 !pr-8" aria-label="Explanation language">
                <option value="en">English</option>
                <option value="roman_ur">Roman Urdu</option>
                <option value="ur">اردو</option>
              </select>
            </label>
          </div>
        </form>

        <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-500">
          <span>Only scan repositories you own or have access to. Nothing is written to GitHub until you approve.</span>
          {source === "github" && (
            <button type="button" onClick={() => setShowHelp(!showHelp)} className="font-medium text-sky-400 hover:text-sky-300">
              {showHelp ? "Hide token help" : "How do I get a token?"}
            </button>
          )}
        </div>
        {source === "github" && showHelp && (
          <div className="fade-up mt-4 rounded-xl border border-white/10 bg-black/30 p-4 text-left text-sm text-slate-300">
            <p className="mb-2">
              Public repositories can be scanned <b>without a token</b>. You need one for private repositories, and to let RepoGuard open a fix pull request or issues.
            </p>
            <ol className="list-decimal space-y-1 pl-5">
              <li>
                Open{" "}
                <a href="https://github.com/settings/personal-access-tokens/new" target="_blank" rel="noreferrer" className="text-sky-400 underline">
                  GitHub → Settings → Developer settings → Fine-grained tokens → Generate new token
                </a>.
              </li>
              <li>Under <b>Repository access</b>, choose <b>Only select repositories</b> and pick the repository to scan.</li>
              <li>
                Under <b>Permissions → Repository</b>, set <b>Contents: Read</b> to scan. For fix pull requests and issues, set{" "}
                <b>Contents</b>, <b>Pull requests</b> and <b>Issues</b> to <b>Read and write</b>.
              </li>
              <li>Generate the token, copy it, and paste it into the token box above.</li>
            </ol>
            <p className="mt-2 text-xs text-slate-500">
              Your token is used only for this scan. It is kept in memory, never saved or logged. Give it a short expiry and delete it when you are done.
            </p>
          </div>
        )}
      </section>

      {error && (
        <div className="fade-up mb-6 flex items-start gap-2 rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
          <Alert size={16} className="mt-0.5 shrink-0" />{error}
        </div>
      )}

      <div ref={resultsRef} className="scroll-mt-4" />

      {scan && (
        <section className="mb-6">
          <AgentPipeline scan={scan} />
          {scan.status === "error" && (
            <div className="fade-up mt-4 flex items-start gap-2 rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
              <Alert size={16} className="mt-0.5 shrink-0" />{scan.error}
            </div>
          )}
        </section>
      )}

      {done && scan && (
        <>
          <section className="mb-4 grid gap-4 md:grid-cols-2">
            <ScoreGauge kind="security" score={scan.scores.security} before={scan.before?.security} counts={scan.scores.counts.security} />
            <ScoreGauge kind="code_health" score={scan.scores.code_health} before={scan.before?.code_health} counts={scan.scores.counts.code_health} />
          </section>

          <section className="mb-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
            {[
              { label: "Open findings", value: all.length },
              { label: "Files scanned", value: scan.files_scanned, sub: scan.ref || "" },
              { label: "Verified fixes", value: verified + approved },
              { label: "Approved", value: approved },
            ].map((s) => (
              <div key={s.label} className="card px-4 py-3">
                <div className="text-2xl font-bold tabular-nums text-white">{s.value}</div>
                <div className="truncate text-xs text-slate-400">{s.label}{s.sub ? <> · <span className="mono">{s.sub}</span></> : null}</div>
              </div>
            ))}
          </section>

          {/* action bar */}
          <section className="card sticky top-3 z-20 mb-4 flex flex-wrap items-center gap-2 !bg-slate-900/85 p-3">
            <button disabled={locked || eligible === 0} onClick={() => startFix("autofix", () => api.autofix(scan.id))} className="btn btn-primary">
              {fixing ? <><Spinner />Fixing {Math.min(fixing.done + 1, fixing.total)}/{fixing.total}</> : <><Wand size={16} />Fix all high-confidence ({eligible})</>}
            </button>
            {selectedFixable.length > 0 && (
              <button disabled={locked} onClick={() => startFix("fixSelected", () => api.fixSelected(scan.id, selectedFixable))}
                className="btn btn-primary" title="Includes medium-confidence findings you chose">
                <Wand size={16} />Fix selected ({selectedFixable.length})
              </button>
            )}
            {fixableIds.length > 0 && selectedFixable.length < fixableIds.length && (
              <button disabled={locked} onClick={() => setSelected(new Set(fixableIds))} className="btn btn-ghost">
                <CheckAll size={16} />Select all fixable ({fixableIds.length})
              </button>
            )}
            {verified > 0 && (
              <button disabled={locked} onClick={() => act("approveAll", () => api.approveAll(scan.id))} className="btn btn-success">
                {busy === "approveAll" ? <><Spinner />Approving…</> : <><CheckAll size={16} />Approve all verified ({verified})</>}
              </button>
            )}
            <button disabled={locked || approved === 0 || needsToken} onClick={() => act("pr", () => api.pr(scan.id))}
              title={needsToken ? "Needs a GitHub token with write access" : ""} className="btn btn-success">
              {busy === "pr" ? <><Spinner />Opening…</> : <><PullRequest size={16} />{scan.source === "local" ? `Apply ${approved} fix(es) to folder` : `Open fix pull request (${approved})`}</>}
            </button>
            {scan.source === "github" && (
              <button disabled={locked || selected.size === 0 || !scan.can_write}
                onClick={() => act("issues", () => api.issues(scan.id, [...selected]))} className="btn btn-ghost">
                {busy === "issues" ? <><Spinner />Creating…</> : <><Issue size={16} />Create issues ({selected.size})</>}
              </button>
            )}
            <button disabled={locked}
              onClick={() => start({ ref: scan.pr && scan.source === "github" ? scan.pr.branch : scan.ref, previous: scan.id })}
              className="btn btn-ghost sm:ml-auto">
              <Refresh size={16} />{scan.pr ? "Scan again (after fixes)" : "Scan again"}
            </button>
          </section>

          <FixProgress scan={scan} />

          {!scan.pr && !fixing && prBlocked && (
            <div className="fade-up mb-4 rounded-xl border border-white/10 bg-slate-900/60 px-4 py-3 text-sm text-slate-300">
              <div className="flex items-start gap-2"><Info size={16} className="mt-0.5 shrink-0 text-sky-300" />{prBlocked}</div>
              {approved > 0 && needsToken && (
                <form className="mt-3 flex flex-wrap gap-2"
                  onSubmit={(e) => { e.preventDefault(); act("pr", () => api.pr(scan.id, prToken.trim())); }}>
                  <label className="relative min-w-0 flex-1">
                    <span className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-500"><Key size={15} /></span>
                    <input value={prToken} onChange={(e) => setPrToken(e.target.value)} type="password" autoComplete="off" required
                      placeholder="GitHub token with write access" className="field mono !pl-9" />
                  </label>
                  <button type="submit" disabled={locked || !prToken.trim()} className="btn btn-success">
                    {busy === "pr" ? <><Spinner />Opening…</> : <><PullRequest size={16} />Open fix pull request ({approved})</>}
                  </button>
                  <button type="button" onClick={() => { setShowHelp(true); window.scrollTo({ top: 0, behavior: "smooth" }); }}
                    className="text-xs font-medium text-sky-400 hover:text-sky-300">How do I get a token?</button>
                </form>
              )}
            </div>
          )}

          {scan.pr && (
            <div className="fade-up mb-4 rounded-2xl border border-emerald-500/40 bg-gradient-to-r from-emerald-500/15 to-teal-500/5 px-5 py-4 text-sm">
              <div className="flex items-center gap-2 font-semibold text-emerald-200"><PullRequest size={18} />
                {scan.pr.url ? "Fix pull request opened" : "Fixes applied"}
              </div>
              <div className="mt-1 text-emerald-100/90">
                {scan.pr.url ? (
                  <>
                    <a className="inline-flex items-center gap-1 font-medium underline" href={scan.pr.url} target="_blank" rel="noreferrer">
                      {scan.pr.url.replace("https://github.com/", "")}<External size={13} />
                    </a>{" "}
                    on branch <span className="mono">{scan.pr.branch}</span>. Review and merge it on GitHub, then scan again to see the new scores.
                  </>
                ) : scan.pr.message}
              </div>
              {scan.pr.skipped.length > 0 && <div className="mt-2 text-amber-200">Skipped: {scan.pr.skipped.join("; ")}</div>}
            </div>
          )}

          {/* filters */}
          <section className="mb-3 flex flex-wrap items-center gap-2">
            <div className="inline-flex rounded-xl border border-white/10 bg-black/30 p-1">
              {(["all", "security", "code_health"] as Filter[]).map((k) => (
                <button key={k} onClick={() => setFilter(k)} className={`tab ${filter === k ? "tab-active" : ""}`}>
                  {k === "all" ? "All" : k === "security" ? "Security" : "Code health"}
                  <span className="ml-1.5 text-xs text-slate-400">{count(k)}</span>
                </button>
              ))}
            </div>
            <div className="flex flex-wrap gap-1.5 sm:ml-auto">
              {SEVERITIES.map((s) => {
                const n = all.filter((f) => f.severity === s).length;
                const on = sevFilter === s;
                return (
                  <button key={s} onClick={() => setSevFilter(on ? "all" : s)} disabled={n === 0}
                    className={`rounded-lg px-2.5 py-1 text-xs font-bold uppercase ring-1 transition disabled:opacity-30 ${SEV_STYLE[s].badge} ${on ? "ring-2 brightness-125" : "opacity-80 hover:opacity-100"}`}>
                    {s} <span className="ml-0.5 tabular-nums">{n}</span>
                  </button>
                );
              })}
            </div>
          </section>

          <section className="space-y-2.5">
            {findings.length === 0 && (
              <div className="card px-4 py-12 text-center">
                <div className="mx-auto mb-3 grid h-12 w-12 place-items-center rounded-2xl bg-emerald-500/15 text-emerald-300"><Shield size={24} /></div>
                <div className="font-semibold text-white">No open findings here</div>
                <div className="mt-1 text-sm text-slate-400">This is a first-pass review, not a guarantee that the code is secure.</div>
              </div>
            )}
            {findings.map((f) => (
              <FindingRow key={f.id} f={f} busy={locked} fixingNow={fixing?.current === f.id ? fixing.step : null} selected={selected.has(f.id)}
                issueUrl={issueFor(f.id)}
                onSelect={(v) => setSelected((prev) => { const n = new Set(prev); if (v) n.add(f.id); else n.delete(f.id); return n; })}
                onFix={() => startFix(f.id, () => api.fix(scan.id, f.id))}
                onApprove={(v) => act(f.id, () => api.approve(scan.id, f.id, v))}
                onRotated={() => act(f.id, () => api.rotated(scan.id, f.id))} />
            ))}
          </section>

          {scan.dismissed.length > 0 && (
            <details className="card mt-6 px-5 py-3 text-sm">
              <summary className="cursor-pointer font-medium text-slate-300">
                Gemini dismissed {scan.dismissed.length} false alarm{scan.dismissed.length === 1 ? "" : "s"}
              </summary>
              <ul className="mt-2 space-y-1.5 text-slate-400">
                {scan.dismissed.map((d, i) => (
                  <li key={i}><span className="mono text-slate-300">{d.file}:{d.line}</span> {d.title}: {d.reason}</li>
                ))}
              </ul>
            </details>
          )}
        </>
      )}

      <footer className="mt-16 flex flex-wrap items-center gap-2 border-t border-white/10 pt-5 text-xs text-slate-500">
        <Shield size={14} />
        <span>RepoGuard is a first-pass static review, not a penetration test or a guarantee of security. Built with Google Gemini and the Google Agent Development Kit.</span>
        {scanId && <span className="mono ml-auto">scan {scanId}</span>}
      </footer>
    </main>
  );
}
