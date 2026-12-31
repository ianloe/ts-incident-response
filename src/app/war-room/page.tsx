"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { ArrowLeft, Clock } from "lucide-react";
import { ThemeToggle } from "@/components/ThemeToggle";
import { SeverityBadge } from "@/components/SeverityBadge";
import { TlpBadge } from "@/components/TlpBadge";

interface IncidentItem {
  id: string;
  referenceCode: string;
  title: string;
  severity: string;
  tlpLevel: string;
  status: string;
  currentPhase: string;
  declaredAt: string;
  isExercise: boolean;
}

export default function WarRoomPage() {
  const [incidents, setIncidents] = useState<IncidentItem[]>([]);
  const [serverOffsetMs, setServerOffsetMs] = useState(0);
  const [nowTick, setNowTick] = useState(Date.now());

  useEffect(() => {
    const fetchAll = () => {
      fetch("/api/incidents")
        .then((r) => (r.ok ? r.json() : null))
        .then((d) => {
          if (!d) return;
          if (d.serverTimeUtc) {
            setServerOffsetMs(new Date(d.serverTimeUtc).getTime() - Date.now());
          }
          setIncidents((d.incidents ?? []).filter((i: IncidentItem) => i.status !== "closed"));
        })
        .catch(() => {});
    };
    fetchAll();
    const poll = setInterval(fetchAll, 15_000);
    const tick = setInterval(() => setNowTick(Date.now()), 1000);
    return () => {
      clearInterval(poll);
      clearInterval(tick);
    };
  }, []);

  function elapsed(iso: string) {
    const s = Math.max(0, Math.floor((nowTick + serverOffsetMs - new Date(iso).getTime()) / 1000));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const sec = s % 60;
    return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(sec).padStart(2, "0")}`;
  }

  return (
    <div className="min-h-screen bg-slate-950 p-6 text-slate-100">
      <header className="mb-6 flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="flex items-center gap-3">
          <img
            src="/icon-192x192.png"
            alt="IR Command logo"
            className="h-9 w-9 rounded-lg border border-slate-700 object-cover"
          />
          <div>
            <h1 className="text-2xl font-bold tracking-tight">IR Command | War Room</h1>
            <p className="text-xs text-slate-400">
              Server-synchronised live incident board (UTC {new Date(nowTick + serverOffsetMs).toISOString()})
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <ThemeToggle />
          <Link
            href="/"
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            <ArrowLeft className="h-4 w-4" aria-hidden="true" />
            <span>Back to Console</span>
          </Link>
        </div>
      </header>

      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
        {incidents.map((inc) => (
          <article
            key={inc.id}
            className="flex flex-col justify-between rounded-xl border border-slate-800 bg-slate-900 p-5 shadow-lg"
          >
            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-sm font-bold text-amber-300">
                  {inc.referenceCode}
                </span>
                <SeverityBadge severity={inc.severity} />
                <TlpBadge level={inc.tlpLevel} />
              </div>
              <h2 className="text-lg font-bold text-slate-50">{inc.title}</h2>
              <p className="text-xs uppercase tracking-wider text-slate-400">
                Phase: {inc.currentPhase} | Status: {inc.status}
              </p>
            </div>

            <div className="mt-6 flex items-center justify-between border-t border-slate-800 pt-4">
              <span className="text-xs text-slate-400">Elapsed</span>
              <div className="inline-flex items-center gap-2 font-mono text-2xl font-bold text-amber-300">
                <Clock className="h-5 w-5" aria-hidden="true" />
                <span>{elapsed(inc.declaredAt)}</span>
              </div>
            </div>
          </article>
        ))}
      </div>
    </div>
  );
}
