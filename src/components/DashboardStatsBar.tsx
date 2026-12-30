"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { Activity, Monitor } from "lucide-react";

interface DashboardStats {
  openCount: number;
  mttdMinutes: number | null;
  mttaMinutes: number | null;
  mttcMinutes: number | null;
  mttrMinutes: number | null;
  evidenceCount: number;
  overdueTasks: number;
  approachingDeadlines: Array<{ id: string }>;
}

export function DashboardStatsBar() {
  const [stats, setStats] = useState<DashboardStats | null>(null);

  useEffect(() => {
    fetch("/api/dashboard/stats")
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (d) setStats(d);
      })
      .catch(() => {});
  }, []);

  if (!stats) return null;

  const fmtMin = (m: number | null) => (m === null ? "N/A" : `${m}m`);

  return (
    <section
      aria-label="Operational response metrics"
      className="rounded-xl border border-slate-800 bg-slate-900/70 p-4"
    >
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-sm font-semibold text-slate-200">
          <Activity className="h-4 w-4 text-amber-400" aria-hidden="true" />
          <span>Live Operations Metrics (Excludes Exercise Mode)</span>
        </div>
        <Link
          href="/war-room"
          className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/50 bg-amber-500/10 px-3 py-1.5 text-xs font-medium text-amber-200 hover:bg-amber-500/20"
        >
          <Monitor className="h-3.5 w-3.5" aria-hidden="true" />
          <span>War Room view</span>
        </Link>
      </div>

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 lg:grid-cols-8">
        <div className="rounded-lg border border-slate-800 bg-slate-950 p-2.5">
          <p className="text-[11px] text-slate-400">Open Incidents</p>
          <p className="text-lg font-bold text-slate-100">{stats.openCount}</p>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-950 p-2.5">
          <p className="text-[11px] text-slate-400">MTTD</p>
          <p className="text-lg font-bold text-slate-100">{fmtMin(stats.mttdMinutes)}</p>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-950 p-2.5">
          <p className="text-[11px] text-slate-400">MTTA</p>
          <p className="text-lg font-bold text-slate-100">{fmtMin(stats.mttaMinutes)}</p>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-950 p-2.5">
          <p className="text-[11px] text-slate-400">MTTC</p>
          <p className="text-lg font-bold text-slate-100">{fmtMin(stats.mttcMinutes)}</p>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-950 p-2.5">
          <p className="text-[11px] text-slate-400">MTTR</p>
          <p className="text-lg font-bold text-slate-100">{fmtMin(stats.mttrMinutes)}</p>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-950 p-2.5">
          <p className="text-[11px] text-slate-400">Evidence Items</p>
          <p className="text-lg font-bold text-slate-100">{stats.evidenceCount}</p>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-950 p-2.5">
          <p className="text-[11px] text-slate-400">Overdue Tasks</p>
          <p className="text-lg font-bold text-amber-300">{stats.overdueTasks}</p>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-950 p-2.5">
          <p className="text-[11px] text-slate-400">Active Clocks</p>
          <p className="text-lg font-bold text-red-300">{stats.approachingDeadlines.length}</p>
        </div>
      </div>
    </section>
  );
}
