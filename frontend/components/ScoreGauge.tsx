"use client";

import type { Severity } from "@/lib/api";
import { Leaf, Shield } from "./Icons";

function grade(score: number) {
  if (score >= 90) return { g: "A", c: "#34d399", from: "#34d399", to: "#22d3ee" };
  if (score >= 75) return { g: "B", c: "#a3e635", from: "#a3e635", to: "#34d399" };
  if (score >= 60) return { g: "C", c: "#fbbf24", from: "#fbbf24", to: "#a3e635" };
  if (score >= 40) return { g: "D", c: "#fb923c", from: "#fb923c", to: "#fbbf24" };
  return { g: "F", c: "#f43f5e", from: "#f43f5e", to: "#fb923c" };
}

const SEV: { k: Severity; label: string; color: string }[] = [
  { k: "critical", label: "Critical", color: "bg-rose-500" },
  { k: "high", label: "High", color: "bg-orange-500" },
  { k: "medium", label: "Medium", color: "bg-amber-400" },
  { k: "low", label: "Low", color: "bg-slate-500" },
];

interface Props {
  kind: "security" | "code_health";
  score: number;
  before?: number | null;
  counts: Record<Severity, number>;
}

export default function ScoreGauge({ kind, score, before, counts }: Props) {
  const { g, c, from, to } = grade(score);
  const r = 54;
  const circ = 2 * Math.PI * r;
  const arc = circ * 0.75; // 270° dial
  const delta = before != null ? score - before : null;
  const total = SEV.reduce((s, x) => s + (counts[x.k] || 0), 0);
  const id = `g-${kind}`;
  const label = kind === "security" ? "Security" : "Code health";

  return (
    <div className="card fade-up flex items-center gap-5 p-5">
      <div className="relative shrink-0">
        <svg width="140" height="140" viewBox="0 0 140 140" role="img" aria-label={`${label} score ${score} out of 100`}>
          <defs>
            <linearGradient id={id} x1="0" y1="1" x2="1" y2="0">
              <stop offset="0%" stopColor={from} />
              <stop offset="100%" stopColor={to} />
            </linearGradient>
          </defs>
          <g transform="rotate(135 70 70)">
            <circle cx="70" cy="70" r={r} stroke="rgba(148,163,184,.14)" strokeWidth="11" fill="none"
              strokeDasharray={`${arc} ${circ}`} strokeLinecap="round" />
            <circle cx="70" cy="70" r={r} stroke={`url(#${id})`} strokeWidth="11" fill="none" strokeLinecap="round"
              strokeDasharray={`${arc * (score / 100)} ${circ}`}
              style={{ transition: "stroke-dasharray 1s cubic-bezier(.2,.8,.2,1)", filter: `drop-shadow(0 0 6px ${c}66)` }} />
          </g>
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-4xl font-bold tabular-nums text-white">{score}</span>
          <span className="text-[11px] text-slate-400">out of 100</span>
        </div>
        <span className="absolute -bottom-1 left-1/2 -translate-x-1/2 rounded-md px-2 py-0.5 text-xs font-bold text-slate-950" style={{ background: c }}>
          Grade {g}
        </span>
      </div>

      <div className="min-w-0 flex-1">
        <div className="flex items-center gap-2 text-slate-300">
          {kind === "security" ? <Shield size={17} /> : <Leaf size={17} />}
          <span className="text-sm font-semibold uppercase tracking-wider">{label}</span>
        </div>
        {delta != null ? (
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="text-slate-500 line-through decoration-slate-600">{before}</span>
            <span className="text-slate-500">→</span>
            <span className="text-2xl font-bold" style={{ color: c }}>{score}</span>
            <span className={`chip ${delta >= 0 ? "!border-emerald-500/40 !text-emerald-300" : "!border-rose-500/40 !text-rose-300"}`}>
              {delta >= 0 ? "▲" : "▼"} {Math.abs(delta)}
            </span>
          </div>
        ) : (
          <div className="mt-1.5 text-sm text-slate-400">{total === 0 ? "No open findings" : `${total} open finding${total === 1 ? "" : "s"}`}</div>
        )}

        <div className="mt-3 flex h-2 overflow-hidden rounded-full bg-slate-800/80">
          {total > 0 && SEV.map((s) => counts[s.k] ? (
            <div key={s.k} className={s.color} style={{ width: `${(counts[s.k] / total) * 100}%` }} title={`${counts[s.k]} ${s.label}`} />
          ) : null)}
        </div>
        <div className="mt-2 grid grid-cols-4 gap-1 text-[11px] text-slate-400">
          {SEV.map((s) => (
            <span key={s.k} className="flex items-center gap-1">
              <span className={`h-1.5 w-1.5 rounded-full ${s.color}`} />
              {counts[s.k] || 0} {s.label}
            </span>
          ))}
        </div>
      </div>
    </div>
  );
}
