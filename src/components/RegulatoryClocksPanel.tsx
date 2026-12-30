"use client";

import React, { useCallback, useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, Clock, ExternalLink } from "lucide-react";

interface RegTemplate {
  id: string;
  code: string;
  name: string;
  jurisdiction: string;
  deadlineHours: number;
  sourceUrl: string;
  lastVerifiedDate: string;
}

interface RegClock {
  id: string;
  title: string;
  triggerEvent: string;
  deadlineAt: string;
  amberAt: string;
  redAt: string;
  ownerName: string | null;
  submittedAt: string | null;
  submissionReference: string | null;
}

export function RegulatoryClocksPanel({
  incidentId,
  canEdit,
  serverOffsetMs,
}: {
  incidentId: string;
  canEdit: boolean;
  serverOffsetMs: number;
}) {
  const [templates, setTemplates] = useState<RegTemplate[]>([]);
  const [clocks, setClocks] = useState<RegClock[]>([]);
  const [selectedCode, setSelectedCode] = useState("sg_pdpa_3d");
  const [triggerEvent, setTriggerEvent] = useState("");
  const [subRef, setSubRef] = useState("");
  const [nowTick, setNowTick] = useState(Date.now());

  const load = useCallback(async () => {
    const [tplRes, clkRes] = await Promise.all([
      fetch("/api/regulatory-templates"),
      fetch(`/api/incidents/${incidentId}/clocks`),
    ]);
    if (tplRes.ok) setTemplates((await tplRes.json()).templates ?? []);
    if (clkRes.ok) setClocks((await clkRes.json()).clocks ?? []);
  }, [incidentId]);

  useEffect(() => {
    load();
    const timer = setInterval(() => setNowTick(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [load]);

  async function handleStartClock(e: React.FormEvent) {
    e.preventDefault();
    const res = await fetch(`/api/incidents/${incidentId}/clocks`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        templateCode: selectedCode,
        triggerEvent: triggerEvent || "Threshold assessment triggered",
      }),
    });
    if (res.ok) {
      setTriggerEvent("");
      await load();
    }
  }

  async function handleMarkSubmitted(clockId: string) {
    const ref = subRef.trim() || `SUB-${Date.now()}`;
    const res = await fetch(`/api/incidents/${incidentId}/clocks`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ clockId, submissionReference: ref }),
    });
    if (res.ok) {
      setSubRef("");
      await load();
    }
  }

  function formatRemaining(clk: RegClock) {
    if (clk.submittedAt) return { label: "SUBMITTED", state: "submitted" as const };
    const serverNow = nowTick + serverOffsetMs;
    const remMs = new Date(clk.deadlineAt).getTime() - serverNow;
    const isRed = serverNow >= new Date(clk.redAt).getTime();
    const isAmber = serverNow >= new Date(clk.amberAt).getTime();
    const absSec = Math.floor(Math.abs(remMs) / 1000);
    const hrs = Math.floor(absSec / 3600);
    const mins = Math.floor((absSec % 3600) / 60);
    const secs = absSec % 60;
    const formatted = `${remMs < 0 ? "-" : ""}${String(hrs).padStart(2, "0")}:${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
    return {
      label: formatted,
      state: remMs < 0 ? ("overdue" as const) : isRed ? ("red" as const) : isAmber ? ("amber" as const) : ("ok" as const),
    };
  }

  return (
    <div className="space-y-3 text-xs">
      {canEdit && (
        <form onSubmit={handleStartClock} className="flex flex-wrap gap-2">
          <select
            value={selectedCode}
            onChange={(e) => setSelectedCode(e.target.value)}
            className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
          >
            {templates.map((t) => (
              <option key={t.code} value={t.code}>
                {t.name} ({t.deadlineHours}h)
              </option>
            ))}
          </select>
          <input
            placeholder="Trigger event (e.g. Assessed notifiable)"
            value={triggerEvent}
            onChange={(e) => setTriggerEvent(e.target.value)}
            className="flex-1 rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
          />
          <button type="submit" className="rounded bg-amber-500 px-3 py-1.5 font-semibold text-slate-950">
            Start clock
          </button>
        </form>
      )}

      {templates.length > 0 && (
        <div className="flex flex-wrap gap-3 text-[11px] text-slate-400">
          {templates.map((t) => (
            <a
              key={t.code}
              href={t.sourceUrl}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 hover:text-amber-300"
            >
              <span>{t.code}</span>
              <ExternalLink className="h-3 w-3" aria-hidden="true" />
              <span>(verified {t.lastVerifiedDate})</span>
            </a>
          ))}
        </div>
      )}

      <div className="space-y-2">
        {clocks.map((clk) => {
          const rem = formatRemaining(clk);
          const badgeClass =
            rem.state === "submitted"
              ? "border-emerald-500/60 bg-emerald-950/70 text-emerald-200"
              : rem.state === "overdue" || rem.state === "red"
                ? "border-red-500 bg-red-950/80 text-red-200"
                : rem.state === "amber"
                  ? "border-amber-500 bg-amber-950/80 text-amber-200"
                  : "border-slate-700 bg-slate-900 text-slate-200";

          return (
            <div
              key={clk.id}
              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950 p-2.5"
            >
              <div>
                <p className="font-semibold text-slate-100">{clk.title}</p>
                <p className="text-slate-400">
                  Trigger: {clk.triggerEvent} | Owner: {clk.ownerName ?? "Unassigned"}
                </p>
                {clk.submissionReference && (
                  <p className="text-emerald-300">Submission ref: {clk.submissionReference}</p>
                )}
              </div>

              <div className="flex items-center gap-2">
                <span className={`inline-flex items-center gap-1.5 rounded border px-2.5 py-1 font-mono font-bold ${badgeClass}`}>
                  {rem.state === "submitted" ? (
                    <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                  ) : rem.state === "overdue" || rem.state === "red" ? (
                    <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
                  ) : (
                    <Clock className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                  <span>
                    {rem.state === "overdue" ? `OVERDUE ${rem.label}` : rem.state === "red" ? `RED ${rem.label}` : rem.state === "amber" ? `AMBER ${rem.label}` : rem.label}
                  </span>
                </span>

                {!clk.submittedAt && canEdit && (
                  <div className="flex gap-1">
                    <input
                      placeholder="Receipt ref"
                      value={subRef}
                      onChange={(e) => setSubRef(e.target.value)}
                      className="w-24 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px]"
                    />
                    <button
                      type="button"
                      onClick={() => handleMarkSubmitted(clk.id)}
                      className="rounded border border-emerald-500/60 bg-emerald-950/60 px-2 py-1 text-[11px] text-emerald-200 hover:bg-emerald-900"
                    >
                      Mark submitted
                    </button>
                  </div>
                )}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
