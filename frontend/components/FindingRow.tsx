"use client";

import { useState } from "react";
import type { Finding } from "@/lib/api";
import DiffView from "./DiffView";
import { Alert, Check, Chevron, External, File, Info, Key, Leaf, Shield, Sparkles, Spinner, Wand, X } from "./Icons";

export const SEV_STYLE: Record<string, { badge: string; stripe: string }> = {
  critical: { badge: "bg-rose-500/15 text-rose-300 ring-rose-500/40", stripe: "bg-rose-500" },
  high: { badge: "bg-orange-500/15 text-orange-300 ring-orange-500/40", stripe: "bg-orange-500" },
  medium: { badge: "bg-amber-400/15 text-amber-200 ring-amber-400/40", stripe: "bg-amber-400" },
  low: { badge: "bg-slate-500/20 text-slate-300 ring-slate-400/30", stripe: "bg-slate-500" },
};

const STATUS: Record<string, { label: string; cls: string; icon?: React.ReactNode }> = {
  none: { label: "", cls: "" },
  proposed: { label: "Patch ready", cls: "text-sky-300 border-sky-500/30 bg-sky-500/10" },
  verified: { label: "Verified", cls: "text-emerald-300 border-emerald-500/30 bg-emerald-500/10", icon: <Check size={13} /> },
  failed: { label: "Not verified", cls: "text-rose-300 border-rose-500/30 bg-rose-500/10", icon: <X size={13} /> },
  approved: { label: "Approved", cls: "text-emerald-950 border-emerald-400 bg-emerald-400", icon: <Check size={13} /> },
};

interface Props {
  f: Finding;
  busy: boolean;
  fixingNow?: string | null;
  selected: boolean;
  issueUrl?: string;
  onSelect: (v: boolean) => void;
  onFix: () => void;
  onApprove: (v: boolean) => void;
  onRotated?: () => void;
}

function Label({ children }: { children: React.ReactNode }) {
  return <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-500">{children}</div>;
}

export default function FindingRow({ f, busy, fixingNow, selected, issueUrl, onSelect, onFix, onApprove, onRotated }: Props) {
  const [open, setOpen] = useState(false);
  const st = STATUS[f.fix_status];
  const sev = SEV_STYLE[f.severity];
  const ring = fixingNow ? "ring-2 ring-sky-400/60 shadow-[0_0_30px_-10px_rgba(56,189,248,.7)]"
    : f.fix_status === "approved" ? "ring-1 ring-emerald-500/50" : "";

  return (
    <div className={`card relative overflow-hidden transition-all duration-300 hover:border-white/20 ${ring}`}>
      <span className={`absolute inset-y-0 left-0 w-1 ${sev.stripe}`} aria-hidden />
      <div className="flex items-center gap-3 py-3 pl-5 pr-4">
        <input type="checkbox" checked={selected} onChange={(e) => onSelect(e.target.checked)}
          className="h-4 w-4 shrink-0 cursor-pointer accent-sky-500" aria-label="Select finding"
          title="Select to fix together or to create GitHub issues" />
        <button onClick={() => setOpen(!open)} className="flex min-w-0 flex-1 items-center gap-3 text-left" aria-expanded={open}>
          <span className={`w-[4.5rem] shrink-0 rounded-md py-1 text-center text-[10.5px] font-bold uppercase tracking-wide ring-1 ${sev.badge}`}>
            {f.severity}
          </span>
          <span className="min-w-0 flex-1">
            <span className="block truncate font-medium text-slate-100">{f.title}</span>
            <span className="mt-0.5 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-xs text-slate-400">
              <span className="mono flex min-w-0 items-center gap-1 truncate"><File size={12} />{f.file}{f.line ? `:${f.line}` : " (git history)"}</span>
              <span className="flex items-center gap-1">
                {f.category === "security" ? <Shield size={12} /> : <Leaf size={12} />}
                {f.category === "security" ? "Security" : "Code health"}
              </span>
              <span>{f.confidence} confidence</span>
              {f.source !== "detector" && (
                <span className="flex items-center gap-1 text-violet-300">
                  <Sparkles size={12} />Gemini{f.source === "both" ? " + detector" : ""}
                </span>
              )}
            </span>
          </span>
          {fixingNow ? (
            <span className="flex shrink-0 items-center gap-1.5 rounded-full border border-sky-500/40 bg-sky-500/10 px-2.5 py-1 text-xs text-sky-200">
              <Spinner />{fixingNow}
            </span>
          ) : st.label ? (
            <span className={`flex shrink-0 items-center gap-1 rounded-full border px-2.5 py-1 text-xs font-semibold ${st.cls}`}>
              {st.icon}{st.label}
            </span>
          ) : null}
          <Chevron size={16} className={`shrink-0 text-slate-500 transition-transform duration-200 ${open ? "rotate-90" : ""}`} />
        </button>
        {/* one-click actions without opening the card */}
        {!fixingNow && f.fixable && (f.fix_status === "none" || f.fix_status === "failed") && (
          <button disabled={busy} onClick={() => { onFix(); setOpen(true); }}
            className="btn btn-primary shrink-0 !px-3 !py-1.5 !text-xs" title="Write a patch and verify it">
            <Wand size={14} />{f.fix_status === "failed" ? "Retry" : "Fix"}
          </button>
        )}
        {!fixingNow && f.fix_status === "verified" && (
          <button disabled={busy} onClick={() => onApprove(true)} className="btn btn-success shrink-0 !px-3 !py-1.5 !text-xs">
            <Check size={14} />Approve
          </button>
        )}
      </div>

      {open && (
        <div className="fade-up space-y-4 border-t border-white/10 bg-black/10 py-4 pl-5 pr-4 text-sm">
          <div>
            <Label>Evidence</Label>
            <pre className="mono overflow-x-auto rounded-xl border border-white/10 bg-black/40 px-3 py-2 text-[12px] text-amber-100">
              {f.line > 0 && <span className="mr-3 select-none text-slate-600">{f.line}</span>}{f.evidence}
            </pre>
          </div>
          <div className="grid gap-4 md:grid-cols-2">
            <div>
              <Label>Why it matters</Label>
              <p className="leading-relaxed text-slate-200">{f.explanation}</p>
            </div>
            <div>
              <Label>Impact</Label>
              <p className="leading-relaxed text-slate-200">{f.impact}</p>
            </div>
          </div>
          {f.fix_diff && (
            <div>
              <Label>Patch {f.fix_note && <span className="ml-1 normal-case tracking-normal text-slate-400">· {f.fix_note}</span>}</Label>
              <DiffView diff={f.fix_diff} />
            </div>
          )}
          {!f.fix_diff && f.fix_note && <p className="text-slate-400">{f.fix_note}</p>}
          {f.followups.length > 0 && (
            <div className="rounded-xl border border-amber-500/25 bg-amber-500/5 px-3 py-2.5">
              <div className="mb-1 flex items-center gap-1.5 text-xs font-semibold text-amber-200"><Alert size={14} />Manual follow-up</div>
              <ul className="list-disc space-y-0.5 pl-5 text-amber-100/90">
                {f.followups.map((x, i) => <li key={i}>{x}</li>)}
              </ul>
            </div>
          )}
          <div className="flex flex-wrap items-center gap-2">
            {f.fixable && f.fix_status !== "approved" && f.fix_status !== "verified" && (
              <button disabled={busy} onClick={onFix} className="btn btn-primary">
                {fixingNow ? <><Spinner />Fixer + Verifier running…</> : <><Wand size={16} />{f.fix_status === "failed" ? "Try fix again" : "Generate & verify fix"}</>}
              </button>
            )}
            {f.fix_status === "verified" && (
              <button disabled={busy} onClick={() => onApprove(true)} className="btn btn-success"><Check size={16} />Approve fix</button>
            )}
            {f.fix_status === "approved" && (
              <button disabled={busy} onClick={() => onApprove(false)} className="btn btn-ghost">Unapprove</button>
            )}
            {f.rotatable && onRotated && (
              <button disabled={busy} onClick={() => {
                if (window.confirm("Only confirm once the old key has been replaced at the provider and no longer works. Mark it as rotated?")) onRotated();
              }} className="btn btn-success"><Key size={16} />Mark key as rotated</button>
            )}
            {!f.fixable && !f.rotatable && (
              <span className="flex items-center gap-1.5 text-xs text-slate-400">
                <Info size={14} />Suggestion only: needs a human decision{f.confidence === "low" ? " (low confidence)" : ""}.
              </span>
            )}
            {issueUrl && (
              <a href={issueUrl} target="_blank" rel="noreferrer" className="btn btn-ghost !py-1.5 text-xs">
                GitHub issue <External size={13} />
              </a>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
