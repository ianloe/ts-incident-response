"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Archive, CheckCircle2, Download, FileText } from "lucide-react";

interface ReportRow {
  id: string;
  reportType: string;
  version: number;
  isRedacted: boolean;
  status: string;
  sha256: string;
  draftReportId: string | null;
  createdAt: string;
}

export function ReportsAndExportPanel({
  incidentId,
  canEdit,
}: {
  incidentId: string;
  canEdit: boolean;
}) {
  const [reports, setReports] = useState<ReportRow[]>([]);
  const [reportType, setReportType] = useState("full_technical");
  const [redacted, setRedacted] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    const res = await fetch(`/api/incidents/${incidentId}/reports`);
    if (res.ok) setReports((await res.json()).reports ?? []);
  }, [incidentId]);

  useEffect(() => {
    load();
  }, [load]);

  async function handleGenerate() {
    setErr(null);
    setBusy(true);
    try {
      const res = await fetch(`/api/incidents/${incidentId}/reports`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "generate",
          reportType,
          isRedacted: redacted,
        }),
      });
      const d = await res.json();
      if (!res.ok) {
        setErr(d.error ?? "Failed to generate report.");
        return;
      }
      await load();
    } finally {
      setBusy(false);
    }
  }

  async function handleApprove(reportId: string) {
    setErr(null);
    const res = await fetch(`/api/incidents/${incidentId}/reports`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "approve", reportId }),
    });
    const d = await res.json();
    if (!res.ok) {
      setErr(d.error ?? "Approval failed.");
      return;
    }
    await load();
  }

  return (
    <div className="space-y-3 text-xs">
      {err && (
        <div role="alert" className="rounded border border-red-500/50 bg-red-950/60 p-2 text-red-200">
          {err}
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950 p-3">
        <div className="flex flex-wrap items-center gap-2">
          <select
            value={reportType}
            onChange={(e) => setReportType(e.target.value)}
            className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-slate-100"
          >
            <option value="executive_summary">Executive Summary (A4)</option>
            <option value="full_technical">Full Technical Report (A4)</option>
            <option value="chain_of_custody">Chain of Custody Certificate (A4)</option>
            <option value="regulator_notification">Regulator Notification Draft (A4)</option>
            <option value="post_incident_review">Post-Incident Review (A4)</option>
          </select>
          <label className="flex items-center gap-1.5 text-slate-300">
            <input
              type="checkbox"
              checked={redacted}
              onChange={(e) => setRedacted(e.target.checked)}
            />
            <span>Redacted variant</span>
          </label>
          {canEdit && (
            <button
              type="button"
              disabled={busy}
              onClick={handleGenerate}
              className="inline-flex items-center gap-1.5 rounded bg-amber-500 px-3 py-1.5 font-semibold text-slate-950 hover:bg-amber-400 disabled:opacity-50"
            >
              <FileText className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{busy ? "Generating..." : "Generate Draft A4 PDF"}</span>
            </button>
          )}
        </div>

        <a
          href={`/api/incidents/${incidentId}/export-bundle`}
          className="inline-flex items-center gap-1.5 rounded border border-emerald-500/60 bg-emerald-950/60 px-3 py-1.5 font-medium text-emerald-200 hover:bg-emerald-900"
        >
          <Archive className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Export Evidence Bundle (.zip)</span>
        </a>
      </div>

      {reports.length > 0 && (
        <div className="space-y-1.5">
          {reports.map((r) => (
            <div
              key={r.id}
              className="flex flex-wrap items-center justify-between gap-2 rounded border border-slate-800 bg-slate-950 px-3 py-2"
            >
              <div>
                <span className="font-semibold text-slate-100">
                  {r.reportType} v{r.version}
                </span>{" "}
                <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] uppercase text-slate-300">
                  {r.status}
                </span>
                {r.isRedacted && (
                  <span className="ml-1 rounded bg-purple-950 px-1.5 py-0.5 text-[10px] text-purple-200">
                    REDACTED
                  </span>
                )}
                <p className="font-mono text-[10px] text-slate-400">SHA-256: {r.sha256}</p>
              </div>
              <div className="flex items-center gap-2">
                <a
                  href={`/api/incidents/${incidentId}/reports?reportId=${r.id}`}
                  className="inline-flex items-center gap-1 rounded border border-slate-700 px-2.5 py-1 text-slate-200 hover:bg-slate-800"
                >
                  <Download className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Download</span>
                </a>
                {r.status === "draft" && canEdit ? (
                  <button
                    type="button"
                    onClick={() => handleApprove(r.id)}
                    className="rounded border border-emerald-500/60 bg-emerald-950/60 px-2.5 py-1 text-emerald-200 hover:bg-emerald-900"
                  >
                    Approve &amp; sign off
                  </button>
                ) : r.status === "approved" ? (
                  <span className="inline-flex items-center gap-1 text-emerald-300">
                    <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Approved</span>
                  </span>
                ) : null}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
