"use client";

import { useEffect, useRef } from "react";
import type { Scan } from "@/lib/api";
import { Bot, Check, Key, Leaf, Search, Shield, Wand, X } from "./Icons";

type Node = { key: string; label: string; sub: string; icon: React.ReactNode };

const ORCH: Node = { key: "orchestrator", label: "Orchestrator", sub: "plans · merges · ranks", icon: <Bot size={16} /> };
const SPECIALISTS: Node[] = [
  { key: "secrets_agent", label: "Secrets", sub: "keys, .env", icon: <Key size={16} /> },
  { key: "dependency_agent", label: "Dependencies", sub: "CVEs via OSV", icon: <Search size={16} /> },
  { key: "code_review_agent", label: "Code review", sub: "auth, config", icon: <Shield size={16} /> },
  { key: "code_health_agent", label: "Code health", sub: "unused, queries", icon: <Leaf size={16} /> },
];
const FIX: Node[] = [
  { key: "fixer_agent", label: "Fixer", sub: "writes a patch", icon: <Wand size={16} /> },
  { key: "verifier_agent", label: "Verifier", sub: "re-runs the check", icon: <Check size={16} /> },
];

const AGENT_COLOR: Record<string, string> = {
  orchestrator: "text-sky-300", secrets_agent: "text-rose-300", dependency_agent: "text-amber-300",
  code_review_agent: "text-violet-300", code_health_agent: "text-emerald-300", fixer_agent: "text-sky-300",
  verifier_agent: "text-fuchsia-300", human: "text-emerald-200",
};

function NodeCard({ n, status }: { n: Node; status: string }) {
  const running = status === "running";
  const done = status === "done";
  const error = status === "error";
  return (
    <div className={`relative overflow-hidden rounded-xl border px-3 py-2.5 transition-all duration-300 ${
      running ? "border-sky-400/70 bg-sky-500/10 shadow-[0_0_24px_-6px_rgba(56,189,248,.6)]"
        : done ? "border-emerald-500/40 bg-emerald-500/5"
        : error ? "border-rose-500/50 bg-rose-500/10"
        : "border-white/10 bg-slate-900/50"}`}>
      <div className="flex items-center gap-2.5">
        <span className={`grid h-8 w-8 shrink-0 place-items-center rounded-lg ${
          running ? "bg-sky-500/20 text-sky-300" : done ? "bg-emerald-500/15 text-emerald-300" : error ? "bg-rose-500/20 text-rose-300" : "bg-slate-800 text-slate-400"}`}>
          {n.icon}
        </span>
        <div className="min-w-0">
          <div className="truncate text-sm font-semibold text-slate-100">{n.label}</div>
          <div className="truncate text-[11px] text-slate-400">{n.sub}</div>
        </div>
        <span className="ml-auto">
          {running && <span className="pulse-ring block h-2.5 w-2.5 rounded-full bg-sky-400" />}
          {done && <Check size={15} className="text-emerald-400" />}
          {error && <X size={15} className="text-rose-400" />}
          {!running && !done && !error && <span className="block h-2 w-2 rounded-full bg-slate-600" />}
        </span>
      </div>
      {running && <div className="shimmer absolute inset-x-0 bottom-0 h-0.5 bg-sky-400/40" />}
    </div>
  );
}

function Connector({ active }: { active: boolean }) {
  return (
    <div className="flex items-center justify-center py-1 lg:px-1 lg:py-0" aria-hidden>
      <div className={`h-5 w-px lg:h-px lg:w-6 ${active ? "bg-gradient-to-b from-sky-400 to-violet-400 lg:bg-gradient-to-r" : "bg-slate-700"}`} />
    </div>
  );
}

export default function AgentPipeline({ scan }: { scan: Scan }) {
  const logRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    logRef.current?.scrollTo({ top: logRef.current.scrollHeight, behavior: "smooth" });
  }, [scan.events.length]);
  const st = (k: string) => scan.agents[k] || "idle";
  const anySpecialist = SPECIALISTS.some((s) => st(s.key) !== "idle");
  const anyFix = FIX.some((s) => st(s.key) !== "idle");
  const phase = scan.fixing ? "Fixing" : { queued: "Queued", fetching: "Reading repository", scanning: "Running detectors",
    reasoning: "Gemini reviewing", done: "Complete", error: "Stopped" }[scan.status];

  return (
    <div className="grid gap-4">
      <div className="card p-5">
        <div className="mb-4 flex items-center gap-2">
          <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-300">Agent pipeline</h2>
          <span className={`chip ${scan.status === "done" && !scan.fixing ? "!text-emerald-300 !border-emerald-500/30" : scan.status === "error" ? "!text-rose-300 !border-rose-500/30" : "!text-sky-300 !border-sky-500/30"}`}>
            {phase}
          </span>
          <span className="ml-auto text-xs text-slate-500">
            {scan.mode === "gemini" ? "Gemini via Google ADK" : "Offline: detectors only"}
          </span>
        </div>
        <div className="flex flex-col lg:flex-row lg:items-center">
          <div className="lg:w-52"><NodeCard n={ORCH} status={st("orchestrator")} /></div>
          <Connector active={anySpecialist} />
          <div className="grid flex-1 grid-cols-1 gap-2 sm:grid-cols-2">
            {SPECIALISTS.map((n) => <NodeCard key={n.key} n={n} status={st(n.key)} />)}
          </div>
          <Connector active={anyFix} />
          <div className="grid gap-2 lg:w-52">
            {FIX.map((n) => <NodeCard key={n.key} n={n} status={st(n.key)} />)}
          </div>
        </div>
        <div className="mt-4 flex flex-wrap gap-x-5 gap-y-1 text-xs text-slate-400">
          {scan.files_scanned > 0 && <span>{scan.files_scanned} files read</span>}
          {scan.files_skipped > 0 && <span>{scan.files_skipped} skipped (too large)</span>}
          <span>Secrets are redacted before any model sees them</span>
        </div>
      </div>

      <div className="card flex flex-col overflow-hidden">
        <div className="flex items-center gap-2 border-b border-white/10 px-4 py-2.5">
          <span className="h-2.5 w-2.5 rounded-full bg-rose-400/80" />
          <span className="h-2.5 w-2.5 rounded-full bg-amber-400/80" />
          <span className="h-2.5 w-2.5 rounded-full bg-emerald-400/80" />
          <span className="ml-2 text-xs font-medium text-slate-400">Live activity</span>
          <span className="ml-auto text-[11px] text-slate-500">{scan.events.length} events</span>
        </div>
        <div ref={logRef} className="mono h-52 overflow-y-auto bg-black/30 px-4 py-3 text-[11.5px] leading-relaxed">
          {scan.events.map((e, i) => (
            <div key={i} className="fade-up flex gap-2">
              <span className="w-11 shrink-0 text-right text-slate-600">{e.t.toFixed(1)}s</span>
              <span className={`w-28 shrink-0 truncate ${AGENT_COLOR[e.agent] || "text-slate-400"}`}>{e.agent.replace("_agent", "")}</span>
              <span className={`min-w-0 break-words ${e.msg.includes("still present") || e.msg.includes("failed") ? "text-rose-300"
                : e.msg.includes("is gone") || e.msg.startsWith("Done") || e.msg.includes("resolved") ? "text-emerald-300" : "text-slate-300"}`}>{e.msg}</span>
            </div>
          ))}
          {scan.events.length === 0 && <div className="text-slate-500">Starting…</div>}
        </div>
      </div>
    </div>
  );
}
