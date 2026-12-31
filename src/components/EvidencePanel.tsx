"use client";

import React, { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FilePlus2,
  QrCode,
  ShieldCheck,
  Upload,
} from "lucide-react";
import { enqueueOfflineAction } from "@/lib/offline-store";

interface EvidenceItem {
  id: string;
  tagNumber: string;
  type: "digital" | "physical";
  title: string;
  what: string;
  sourceSystem: string;
  collectedAtClient: string;
  collectedAtServer: string;
  clockDriftMs: number;
  clockDriftFlagged: boolean;
  whereLocation: string;
  howCollected: string;
  toolUsed: string;
  originalFilename: string | null;
  byteSize: number;
  sha256Client: string | null;
  sha256Server: string | null;
  lockMode: string | null;
  retainUntil: string | null;
  legalHold: boolean;
  scanStatus: string;
}

interface CustodyEvent {
  id: string;
  evidenceId: string;
  action: string;
  actorName: string;
  purpose: string;
  sha256AtEvent: string | null;
  occurredAt: string;
}

interface TransferRequest {
  id: string;
  evidenceId: string;
  fromUserId: string;
  toUserId: string;
  purpose: string;
  status: string;
  expiresAt: string;
}

interface IntegrityReport {
  overallValid: boolean;
  verifiedAtUtc: string;
  auditChain: { valid: boolean; totalEntries: number; reason: string | null };
  evidenceResults: Array<{
    evidenceId: string;
    tagNumber: string;
    status: string;
    expectedSha256: string | null;
    actualSha256: string | null;
  }>;
}

async function computeBrowserSha256(file: File): Promise<string> {
  const buf = await file.arrayBuffer();
  const hashBuf = await crypto.subtle.digest("SHA-256", buf);
  return Array.from(new Uint8Array(hashBuf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function EvidencePanel({
  incidentId,
  canCollect,
  canVerify,
}: {
  incidentId: string;
  canCollect: boolean;
  canVerify: boolean;
}) {
  const [items, setItems] = useState<EvidenceItem[]>([]);
  const [custody, setCustody] = useState<CustodyEvent[]>([]);
  const [transferRequests, setTransferRequests] = useState<TransferRequest[]>([]);
  const [notice, setNotice] = useState<string>("");
  const [loading, setLoading] = useState(true);
  const [showForm, setShowForm] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [integrityReport, setIntegrityReport] = useState<IntegrityReport | null>(null);

  // Capture form state
  const [evType, setEvType] = useState<"digital" | "physical">("digital");
  const [title, setTitle] = useState("");
  const [what, setWhat] = useState("");
  const [sourceSystem, setSourceSystem] = useState("");
  const [whereLocation, setWhereLocation] = useState("");
  const [howCollected, setHowCollected] = useState("");
  const [toolUsed, setToolUsed] = useState("");
  const [legalHold, setLegalHold] = useState(false);
  const [retentionDays, setRetentionDays] = useState(2555);
  const [file, setFile] = useState<File | null>(null);
  const [clientHash, setClientHash] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const loadEvidence = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch(`/api/incidents/${incidentId}/evidence`);
      if (!res.ok) return;
      const data = await res.json();
      setItems(data.items ?? []);
      setCustody(data.custody ?? []);
      setTransferRequests(data.transferRequests ?? []);
      setNotice(data.iso27037Notice ?? "");
    } finally {
      setLoading(false);
    }
  }, [incidentId]);

  useEffect(() => {
    loadEvidence();
  }, [loadEvidence]);

  async function handleFileChange(e: React.ChangeEvent<HTMLInputElement>) {
    const selected = e.target.files?.[0] ?? null;
    setFile(selected);
    setClientHash(null);
    if (selected) {
      const digest = await computeBrowserSha256(selected);
      setClientHash(digest);
    }
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setStatusMsg(null);
    setSubmitting(true);

    try {
      let res: Response;
      const nowIso = new Date().toISOString();
      const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || "Asia/Singapore";

      if (evType === "digital") {
        if (!file) {
          setError("Select a file to upload.");
          return;
        }
        const sha = clientHash ?? (await computeBrowserSha256(file));
        const form = new FormData();
        form.set("type", "digital");
        form.set("title", title);
        form.set("what", what);
        form.set("sourceSystem", sourceSystem);
        form.set("whereLocation", whereLocation);
        form.set("howCollected", howCollected);
        form.set("toolUsed", toolUsed);
        form.set("collectedAtClient", nowIso);
        form.set("clientTimezone", tz);
        form.set("sha256Client", sha);
        form.set("retentionDays", String(retentionDays));
        form.set("legalHold", String(legalHold));
        form.set("file", file);

        try {
          if (typeof navigator !== "undefined" && !navigator.onLine) {
            throw new Error("offline");
          }
          res = await fetch(`/api/incidents/${incidentId}/evidence`, {
            method: "POST",
            body: form,
          });
        } catch {
          const rawBytes = new Uint8Array(await file.arrayBuffer());
          const queued = await enqueueOfflineAction({
            url: `/api/incidents/${incidentId}/evidence`,
            method: "POST",
            payload: {
              type: "digital",
              title,
              what,
              sourceSystem,
              whereLocation,
              howCollected,
              toolUsed,
              clientTimezone: tz,
              retentionDays,
              legalHold,
            },
            rawBytesForHash: rawBytes,
            fileMeta: { name: file.name, type: file.type || "application/octet-stream" },
          });
          setStatusMsg(
            `Offline: evidence queued locally (${queued.sha256AtCapture.slice(0, 12)}...) at ${queued.capturedAtClient}.`
          );
          setShowForm(false);
          return;
        }
      } else {
        const physicalPayload = {
          type: "physical",
          title,
          what,
          sourceSystem,
          whereLocation,
          howCollected,
          toolUsed,
          collectedAtClient: nowIso,
          clientTimezone: tz,
          retentionDays,
          legalHold,
        };
        try {
          if (typeof navigator !== "undefined" && !navigator.onLine) {
            throw new Error("offline");
          }
          res = await fetch(`/api/incidents/${incidentId}/evidence`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(physicalPayload),
          });
        } catch {
          const queued = await enqueueOfflineAction({
            url: `/api/incidents/${incidentId}/evidence`,
            method: "POST",
            payload: physicalPayload,
          });
          setStatusMsg(
            `Offline: physical evidence queued locally at ${queued.capturedAtClient}.`
          );
          setShowForm(false);
          return;
        }
      }

      const data = await res.json();
      if (!res.ok) {
        setError(data.error ?? "Evidence submission failed.");
        return;
      }

      setStatusMsg(`Evidence ${data.evidence.tagNumber} locked and recorded in custody ledger.`);
      setTitle("");
      setWhat("");
      setSourceSystem("");
      setWhereLocation("");
      setHowCollected("");
      setToolUsed("");
      setFile(null);
      setClientHash(null);
      setShowForm(false);
      await loadEvidence();
    } finally {
      setSubmitting(false);
    }
  }

  async function handleVerifyIntegrity() {
    setError(null);
    const res = await fetch(`/api/incidents/${incidentId}/verify-integrity`, {
      method: "POST",
    });
    const data = await res.json();
    if (!res.ok) {
      setError(data.error ?? "Integrity verification failed.");
      return;
    }
    setIntegrityReport(data);
  }

  return (
    <div className="mt-4 space-y-4 border-t border-slate-800 pt-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h4 className="text-sm font-semibold text-slate-200">
            Evidence &amp; Chain of Custody ({items.length})
          </h4>
          {notice && <p className="text-xs text-slate-400">{notice}</p>}
        </div>
        <div className="flex flex-wrap gap-2">
          {canVerify && (
            <button
              type="button"
              onClick={handleVerifyIntegrity}
              className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/50 bg-emerald-950/50 px-3 py-1.5 text-xs font-medium text-emerald-200 hover:bg-emerald-950"
            >
              <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Verify integrity</span>
            </button>
          )}
          {canCollect && (
            <button
              type="button"
              onClick={() => setShowForm((v) => !v)}
              className="inline-flex items-center gap-1.5 rounded-lg bg-amber-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-amber-400"
            >
              <FilePlus2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Capture evidence</span>
            </button>
          )}
        </div>
      </div>

      {error && (
        <div role="alert" className="rounded-lg border border-red-500/50 bg-red-950/60 p-3 text-xs text-red-200">
          {error}
        </div>
      )}
      {statusMsg && (
        <div role="status" className="rounded-lg border border-emerald-500/50 bg-emerald-950/60 p-3 text-xs text-emerald-200">
          {statusMsg}
        </div>
      )}

      {integrityReport && (
        <div className="rounded-lg border border-slate-700 bg-slate-950 p-3 text-xs">
          <div className="flex items-center gap-2 font-semibold">
            {integrityReport.overallValid ? (
              <>
                <CheckCircle2 className="h-4 w-4 text-emerald-400" aria-hidden="true" />
                <span className="text-emerald-300">
                  Integrity verified ({integrityReport.evidenceResults.length} items,{" "}
                  {integrityReport.auditChain.totalEntries} audit entries)
                </span>
              </>
            ) : (
              <>
                <AlertTriangle className="h-4 w-4 text-red-400" aria-hidden="true" />
                <span className="text-red-300">Integrity verification failed</span>
              </>
            )}
          </div>
          {integrityReport.evidenceResults.map((r) => (
            <p key={r.evidenceId} className="mt-1 font-mono text-slate-400">
              {r.tagNumber}: {r.status}
            </p>
          ))}
        </div>
      )}

      {showForm && (
        <form onSubmit={handleSubmit} className="space-y-3 rounded-lg border border-slate-700 bg-slate-950 p-4 text-xs">
          <div className="grid gap-3 md:grid-cols-2">
            <div>
              <label className="mb-1 block text-slate-300">Evidence type</label>
              <select
                value={evType}
                onChange={(e) => setEvType(e.target.value as "digital" | "physical")}
                className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-slate-100"
              >
                <option value="digital">Digital artefact (Object Lock WORM)</option>
                <option value="physical">Physical item (QR tag)</option>
              </select>
            </div>
            <div>
              <label className="mb-1 block text-slate-300">Title</label>
              <input
                required
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="Auth server journalctl export"
                className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-slate-100"
              />
            </div>
            <div>
              <label className="mb-1 block text-slate-300">What was collected</label>
              <input
                required
                value={what}
                onChange={(e) => setWhat(e.target.value)}
                placeholder="System authentication logs 00:00-06:00 UTC"
                className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-slate-100"
              />
            </div>
            <div>
              <label className="mb-1 block text-slate-300">Source system</label>
              <input
                required
                value={sourceSystem}
                onChange={(e) => setSourceSystem(e.target.value)}
                placeholder="auth-prod-01.internal"
                className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-slate-100"
              />
            </div>
            <div>
              <label className="mb-1 block text-slate-300">Where collected</label>
              <input
                required
                value={whereLocation}
                onChange={(e) => setWhereLocation(e.target.value)}
                placeholder="Singapore DC Rack B4"
                className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-slate-100"
              />
            </div>
            <div>
              <label className="mb-1 block text-slate-300">How collected &amp; tool used</label>
              <div className="grid grid-cols-2 gap-2">
                <input
                  required
                  value={howCollected}
                  onChange={(e) => setHowCollected(e.target.value)}
                  placeholder="Live acquisition"
                  className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-slate-100"
                />
                <input
                  required
                  value={toolUsed}
                  onChange={(e) => setToolUsed(e.target.value)}
                  placeholder="journalctl / dd"
                  className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-slate-100"
                />
              </div>
            </div>
          </div>

          {evType === "digital" && (
            <div>
              <label className="mb-1 block text-slate-300">File (SHA-256 computed in browser before upload)</label>
              <input
                type="file"
                required
                onChange={handleFileChange}
                className="block w-full text-slate-300"
              />
              {clientHash && (
                <p className="mt-1 font-mono text-[11px] text-emerald-300">
                  Browser SHA-256: {clientHash}
                </p>
              )}
            </div>
          )}

          <div className="grid gap-2 md:grid-cols-2">
            <div>
              <label className="mb-1 block text-slate-300">Object Lock retention (1 to 3650 days)</label>
              <input
                type="number"
                min={1}
                max={3650}
                value={retentionDays}
                onChange={(e) => {
                  const val = Math.max(1, Math.min(3650, Math.round(Number(e.target.value) || 1)));
                  setRetentionDays(val);
                }}
                className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-slate-100"
              />
              <p className="mt-1 text-[11px] text-amber-300">
                Lock expiry: {new Date(Date.now() + retentionDays * 86_400_000).toISOString().slice(0, 10)} (cannot be shortened once locked)
              </p>
            </div>
            <label className="flex items-center gap-2 self-center text-slate-300">
              <input
                type="checkbox"
                checked={legalHold}
                onChange={(e) => setLegalHold(e.target.checked)}
                className="h-4 w-4 rounded border-slate-600 bg-slate-900"
              />
              <span>Place under Legal Hold immediately</span>
            </label>
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="inline-flex items-center gap-1.5 rounded bg-amber-500 px-3 py-1.5 font-semibold text-slate-950 hover:bg-amber-400 disabled:opacity-50"
          >
            <Upload className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{submitting ? "Uploading & locking..." : "Submit to Object Lock"}</span>
          </button>
        </form>
      )}

      {loading ? (
        <p className="text-xs text-slate-400">Loading evidence register...</p>
      ) : items.length === 0 ? (
        <p className="text-xs text-slate-500">No evidence items recorded yet.</p>
      ) : (
        <div className="space-y-2">
          {items.map((item) => (
            <div
              key={item.id}
              className="rounded-lg border border-slate-800 bg-slate-950/80 p-3 text-xs"
            >
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono font-semibold text-amber-300">
                      {item.tagNumber}
                    </span>
                    <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[11px] uppercase text-slate-300">
                      {item.type}
                    </span>
                    {item.legalHold && (
                      <span className="rounded border border-red-500/60 bg-red-950/70 px-1.5 py-0.5 text-[11px] font-semibold text-red-200">
                        LEGAL HOLD
                      </span>
                    )}
                    {item.clockDriftFlagged && (
                      <span className="rounded border border-amber-500/60 bg-amber-950/70 px-1.5 py-0.5 text-[11px] text-amber-200">
                        Clock drift: {item.clockDriftMs}ms
                      </span>
                    )}
                    <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[11px] text-slate-300">
                      Scan: {item.scanStatus}
                    </span>
                  </div>
                  <p className="mt-1 font-medium text-slate-100">{item.title}</p>
                  <p className="text-slate-400">
                    Source: {item.sourceSystem} | Tool: {item.toolUsed}
                  </p>
                  {item.sha256Server && (
                    <p className="mt-1 font-mono text-[11px] text-slate-400">
                      SHA-256: {item.sha256Server}
                    </p>
                  )}
                </div>

                <div className="flex flex-wrap gap-2">
                  {item.type === "digital" && (
                    <button
                      type="button"
                      onClick={async () => {
                        const purpose = window.prompt(
                          "State purpose for downloading this evidence:",
                          "Forensic inspection"
                        );
                        if (!purpose || purpose.trim().length < 3) return;
                        const res = await fetch(`/api/evidence/${item.id}/download`, {
                          method: "POST",
                          headers: { "Content-Type": "application/json" },
                          body: JSON.stringify({ purpose: purpose.trim() }),
                        });
                        if (!res.ok) {
                          const d = await res.json().catch(() => ({}));
                          alert(d.error ?? "Download failed.");
                          return;
                        }
                        const blob = await res.blob();
                        const url = URL.createObjectURL(blob);
                        const a = document.createElement("a");
                        a.href = url;
                        a.download = `${item.tagNumber}.bin`;
                        document.body.appendChild(a);
                        a.click();
                        a.remove();
                        URL.revokeObjectURL(url);
                      }}
                      className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-slate-200 hover:bg-slate-800"
                    >
                      <Download className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>Download</span>
                    </button>
                  )}
                  {item.type === "digital" && item.scanStatus !== "clean" && (
                    <button
                      type="button"
                      onClick={async () => {
                        setError(null);
                        setStatusMsg(null);
                        const res = await fetch(`/api/evidence/${item.id}/rescan`, {
                          method: "POST",
                        });
                        const d = await res.json().catch(() => ({}));
                        if (!res.ok) {
                          setError(d.error ?? "Rescan failed.");
                          return;
                        }
                        setStatusMsg(`Rescan complete for ${item.tagNumber}: ${d.scanStatus}.`);
                        await loadEvidence();
                      }}
                      className="inline-flex items-center gap-1 rounded border border-amber-500/50 bg-amber-950/40 px-2.5 py-1 text-amber-200 hover:bg-amber-950"
                    >
                      <span>Rescan</span>
                    </button>
                  )}
                  <a
                    href={`/api/evidence/${item.id}/qr`}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-slate-200 hover:bg-slate-800"
                  >
                    <QrCode className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>QR label</span>
                  </a>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}

      {transferRequests.filter((tr) => tr.status === "pending").length > 0 && (
        <div className="rounded-lg border border-amber-500/40 bg-amber-950/30 p-3 space-y-2 text-xs">
          <h5 className="font-semibold text-amber-200">Pending Custody Transfer Requests</h5>
          {transferRequests
            .filter((tr) => tr.status === "pending")
            .map((tr) => (
              <div
                key={tr.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded border border-slate-800 bg-slate-950 p-2"
              >
                <div>
                  <p className="text-slate-200">{tr.purpose}</p>
                  <p className="text-[11px] text-slate-400">
                    Expires: {new Date(tr.expiresAt).toLocaleString("en-GB")}
                  </p>
                </div>
                <div className="flex gap-1.5">
                  <button
                    type="button"
                    onClick={async () => {
                      const pw = window.prompt("Enter your password to accept custody:");
                      if (!pw) return;
                      const res = await fetch(`/api/evidence/${tr.evidenceId}/transfer`, {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({
                          stage: "accept",
                          purpose: tr.purpose,
                          password: pw,
                        }),
                      });
                      const d = await res.json();
                      if (!res.ok) setError(d.error ?? "Accept failed.");
                      else setStatusMsg("Custody transfer accepted.");
                      await loadEvidence();
                    }}
                    className="rounded bg-emerald-500 px-2.5 py-1 font-semibold text-slate-950"
                  >
                    Accept
                  </button>
                  <button
                    type="button"
                    onClick={async () => {
                      const res = await fetch(`/api/evidence/${tr.evidenceId}/transfer`, {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ stage: "reject" }),
                      });
                      if (!res.ok) setError((await res.json()).error ?? "Reject failed.");
                      await loadEvidence();
                    }}
                    className="rounded border border-slate-700 px-2.5 py-1 text-slate-300"
                  >
                    Reject
                  </button>
                  <button
                    type="button"
                    onClick={async () => {
                      const res = await fetch(`/api/evidence/${tr.evidenceId}/transfer`, {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ stage: "cancel" }),
                      });
                      if (!res.ok) setError((await res.json()).error ?? "Cancel failed.");
                      await loadEvidence();
                    }}
                    className="rounded border border-red-500/50 px-2.5 py-1 text-red-200"
                  >
                    Cancel
                  </button>
                </div>
              </div>
            ))}
        </div>
      )}

      {custody.length > 0 && (
        <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
          <h5 className="mb-2 text-xs font-semibold text-slate-300">Recent Custody Ledger</h5>
          <ul className="space-y-1 text-[11px] text-slate-400">
            {custody.slice(0, 5).map((ev) => (
              <li key={ev.id}>
                <span className="font-semibold text-slate-200">{ev.action}</span> by {ev.actorName}:{" "}
                {ev.purpose}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
