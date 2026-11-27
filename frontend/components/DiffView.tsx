/** Unified diff with old/new line numbers and coloured additions/removals. */
export default function DiffView({ diff }: { diff: string }) {
  let oldN = 0;
  let newN = 0;
  const rows = diff.split("\n").map((l, i) => {
    if (l.startsWith("---") || l.startsWith("+++")) {
      return l.startsWith("+++") ? (
        <div key={i} className="sticky top-0 border-b border-white/10 bg-slate-900/95 px-3 py-1.5 font-semibold text-slate-200">
          {l.replace(/^\+\+\+ (b\/)?/, "")}
        </div>
      ) : null;
    }
    const hunk = l.match(/^@@ -(\d+)(?:,\d+)? \+(\d+)/);
    if (hunk) {
      oldN = Number(hunk[1]);
      newN = Number(hunk[2]);
      return <div key={i} className="bg-sky-500/10 px-3 py-0.5 text-sky-300">{l}</div>;
    }
    let cls = "text-slate-400";
    let a: number | string = "";
    let b: number | string = "";
    let sign = " ";
    if (l.startsWith("+")) { cls = "bg-emerald-500/12 text-emerald-200"; b = newN++; sign = "+"; }
    else if (l.startsWith("-")) { cls = "bg-rose-500/12 text-rose-200"; a = oldN++; sign = "−"; }
    else if (l.length) { a = oldN++; b = newN++; }
    else return null;
    return (
      <div key={i} className={`flex ${cls}`}>
        <span className="w-10 shrink-0 select-none pr-2 text-right text-slate-600">{a}</span>
        <span className="w-10 shrink-0 select-none pr-2 text-right text-slate-600">{b}</span>
        <span className="w-4 shrink-0 select-none">{sign}</span>
        <span className="whitespace-pre pr-4">{l.slice(1) || " "}</span>
      </div>
    );
  });
  return (
    <div className="mono max-h-96 overflow-auto rounded-xl border border-white/10 bg-black/40 text-[12px] leading-5">
      {rows}
    </div>
  );
}
