import React from "react";

const TLP_STYLES: Record<string, string> = {
  "TLP:CLEAR": "border-slate-500 bg-slate-800 text-slate-100",
  "TLP:GREEN": "border-emerald-500/60 bg-emerald-950/70 text-emerald-200",
  "TLP:AMBER": "border-amber-500/60 bg-amber-950/70 text-amber-200",
  "TLP:AMBER+STRICT": "border-amber-400 bg-amber-950 text-amber-100",
  "TLP:RED": "border-red-500/70 bg-red-950/80 text-red-200",
};

export function TlpBadge({ level }: { level: string }) {
  const style = TLP_STYLES[level] ?? "border-slate-600 bg-slate-800 text-slate-200";
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 text-xs font-semibold tracking-wide ${style}`}
    >
      {level}
    </span>
  );
}
