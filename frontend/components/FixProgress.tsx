"use client";

import type { Scan } from "@/lib/api";
import { Check, Spinner, Wand, X } from "./Icons";

/** Live panel while the Fixer and Verifier agents work through findings. */
export default function FixProgress({ scan }: { scan: Scan }) {
  const fx = scan.fixing;
  if (!fx) return null;
  const pct = fx.total ? Math.round((fx.done / fx.total) * 100) : 0;
  const recent = scan.events.filter((e) => e.agent === "fixer_agent" || e.agent === "verifier_agent").slice(-5);
  const verifier = fx.agent === "verifier_agent";

  return (
    <section className="card fade-up mb-4 overflow-hidden !border-sky-500/30" aria-live="polite">
      <div className="flex flex-wrap items-center gap-3 px-5 pt-4">
        <span className="grid h-9 w-9 place-items-center rounded-xl bg-gradient-to-br from-sky-500 to-indigo-500 text-white shadow-lg shadow-sky-500/30">
          <Wand size={18} />
        </span>
        <div>
          <div className="font-semibold text-white">
            Fixing {Math.min(fx.done + 1, fx.total)} of {fx.total}
          </div>
          <div className="text-xs text-slate-400">{fx.elapsed.toFixed(0)}s elapsed · every patch is re-checked before you can approve it</div>
        </div>
        <div className="ml-auto flex gap-2">
          <span className="chip !border-emerald-500/30 !text-emerald-300"><Check size={12} />{fx.verified} verified</span>
          <span className="chip !border-rose-500/30 !text-rose-300"><X size={12} />{fx.failed} not verified</span>
        </div>
      </div>

      <div className="mx-5 mt-4 h-2 overflow-hidden rounded-full bg-slate-800">
        <div className="relative h-full rounded-full bg-gradient-to-r from-sky-500 to-violet-500 transition-all duration-700" style={{ width: `${Math.max(pct, 3)}%` }}>
          <div className="shimmer absolute inset-0" />
        </div>
      </div>

      {fx.current && (
        <div className="mx-5 mt-3 flex min-w-0 items-center gap-2 text-sm">
          <span className={`flex shrink-0 items-center gap-1.5 rounded-md px-2 py-0.5 text-xs font-semibold ${verifier ? "bg-fuchsia-500/15 text-fuchsia-200" : "bg-sky-500/15 text-sky-200"}`}>
            <Spinner />{verifier ? "Verifier" : "Fixer"}
          </span>
          <span className="mono shrink-0 text-slate-500">{fx.current}</span>
          <span className="min-w-0 truncate text-slate-200">{fx.title}</span>
          <span className="hidden shrink-0 text-slate-400 sm:inline">· {fx.step}…</span>
        </div>
      )}

      <div className="mono mt-3 space-y-0.5 border-t border-white/10 bg-black/20 px-5 py-2.5 text-[11.5px]">
        {recent.length === 0 && <div className="text-slate-500">Starting…</div>}
        {recent.map((e, i) => (
          <div key={i} className="flex gap-2">
            <span className={`w-14 shrink-0 ${e.agent === "verifier_agent" ? "text-fuchsia-300" : "text-sky-300"}`}>
              {e.agent === "verifier_agent" ? "verifier" : "fixer"}
            </span>
            <span className={`min-w-0 truncate ${e.msg.includes("still present") ? "text-rose-300" : e.msg.includes("is gone") || e.msg.includes("resolved") ? "text-emerald-300" : "text-slate-300"}`}>
              {e.msg}
            </span>
          </div>
        ))}
      </div>
    </section>
  );
}
