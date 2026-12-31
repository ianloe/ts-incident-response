"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import {
  CheckCircle2,
  Clock,
  LogOut,
  Plus,
  Settings,
  ShieldAlert,
} from "lucide-react";
import { SeverityBadge } from "./SeverityBadge";
import { TlpBadge } from "./TlpBadge";
import { EvidencePanel } from "./EvidencePanel";
import { IncidentCollaborationPanel } from "./IncidentCollaborationPanel";
import { DashboardStatsBar } from "./DashboardStatsBar";
import { ThemeToggle } from "./ThemeToggle";
import {
  flushOfflineQueue,
  getEncryptedCache,
  listOfflineQueue,
  OfflineQueueItem,
  removeOfflineQueueItem,
  setEncryptedCache,
  wipeOfflineStore,
} from "@/lib/offline-store";

interface UserProfile {
  id: string;
  email: string;
  displayName: string;
  orgRole: string;
  timezone: string;
  totpEnabled: boolean;
  mfaVerified: boolean;
}

interface IncidentItem {
  id: string;
  referenceCode: string;
  title: string;
  summary: string;
  incidentType: string;
  severity: string;
  tlpLevel: string;
  status: string;
  isRestricted: boolean;
  isExercise: boolean;
  aiEnabled: boolean;
  declaredAt: string;
  version: number;
  myRole: string;
}

interface IncidentWorkspaceProps {
  user: UserProfile;
  onSignedOut: () => void;
  onRefreshUser: () => void;
}

function formatInTimezone(iso: string, timeZone: string): string {
  try {
    return new Intl.DateTimeFormat("en-GB", {
      timeZone,
      dateStyle: "medium",
      timeStyle: "medium",
      timeZoneName: "shortOffset",
    }).format(new Date(iso));
  } catch {
    return iso;
  }
}

export function IncidentWorkspace({
  user,
  onSignedOut,
  onRefreshUser,
}: IncidentWorkspaceProps) {
  const [incidents, setIncidents] = useState<IncidentItem[]>([]);
  const [serverOffsetMs, setServerOffsetMs] = useState(0);
  const [nowTick, setNowTick] = useState(Date.now());
  const [loading, setLoading] = useState(true);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Declare incident form state
  const [showDeclare, setShowDeclare] = useState(false);
  const [title, setTitle] = useState("");
  const [summary, setSummary] = useState("");
  const [severity, setSeverity] = useState("sev2_high");
  const [tlpLevel, setTlpLevel] = useState("TLP:AMBER");
  const [isRestricted, setIsRestricted] = useState(false);
  const [isExercise, setIsExercise] = useState(false);
  const [isOnline, setIsOnline] = useState(true);
  const [pendingQueue, setPendingQueue] = useState<OfflineQueueItem[]>([]);
  const [conflicts, setConflicts] = useState<OfflineQueueItem[]>([]);

  const loadIncidents = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch("/api/incidents");
      if (!res.ok) return;
      const data = await res.json();
      if (data.serverTimeUtc) {
        setServerOffsetMs(new Date(data.serverTimeUtc).getTime() - Date.now());
      }
      const list = data.incidents ?? [];
      setIncidents(list);
      await setEncryptedCache("assigned_incidents", list);
    } catch {
      const cached = await getEncryptedCache<IncidentItem[]>("assigned_incidents");
      if (cached) setIncidents(cached);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    setIsOnline(typeof navigator !== "undefined" ? navigator.onLine : true);
    const refreshQueue = async () => {
      const q = await listOfflineQueue();
      setPendingQueue(q);
      setConflicts(q.filter((i) => i.status === "conflict"));
    };
    const onOnline = async () => {
      setIsOnline(true);
      const res = await flushOfflineQueue();
      if (res.synced > 0) await loadIncidents();
      await refreshQueue();
    };
    const onOffline = () => setIsOnline(false);

    window.addEventListener("online", onOnline);
    window.addEventListener("offline", onOffline);
    refreshQueue();
    loadIncidents();
    const timer = setInterval(() => setNowTick(Date.now()), 1000);
    return () => {
      window.removeEventListener("online", onOnline);
      window.removeEventListener("offline", onOffline);
      clearInterval(timer);
    };
  }, [loadIncidents]);

  function formatElapsed(declaredIso: string): string {
    const serverNow = nowTick + serverOffsetMs;
    const diffSec = Math.max(0, Math.floor((serverNow - new Date(declaredIso).getTime()) / 1000));
    const hrs = Math.floor(diffSec / 3600);
    const mins = Math.floor((diffSec % 3600) / 60);
    const secs = diffSec % 60;
    return `${String(hrs).padStart(2, "0")}:${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
  }

  async function handleDeclareIncident(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setFeedback(null);
    const res = await fetch("/api/incidents", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        title,
        summary,
        severity,
        tlpLevel,
        isRestricted,
        isExercise,
        clientCreatedAt: new Date().toISOString(),
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      setError(data.error ?? "Failed to declare incident.");
      return;
    }
    setTitle("");
    setSummary("");
    setIsRestricted(false);
    setIsExercise(false);
    setShowDeclare(false);
    setFeedback(`Incident ${data.incident.referenceCode} declared.`);
    await loadIncidents();
  }

  async function handleSignOut() {
    const q = await listOfflineQueue();
    if (q.length > 0) {
      const confirmed = window.confirm(
        `You have ${q.length} unsynced offline item(s). Signing out will clear local cached data. Continue?`
      );
      if (!confirmed) return;
    }
    await fetch("/api/auth/logout", { method: "POST" });
    await wipeOfflineStore();
    onSignedOut();
  }

  const canDeclare = user.orgRole === "administrator" || user.orgRole === "incident_commander";

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800 bg-slate-900/80 backdrop-blur">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-4 py-3">
          <div className="flex items-center gap-3">
            <img
              src="/icon-192x192.png"
              alt="IR Command logo"
              className="h-8 w-8 rounded-lg border border-slate-700 object-cover"
            />
            <div>
              <span className="text-base font-bold tracking-tight">IR Command</span>
              <span className="ml-2 rounded bg-slate-800 px-2 py-0.5 text-xs text-slate-300">
                {user.timezone}
              </span>
              <span
                className={`ml-2 rounded border px-2 py-0.5 text-xs font-medium ${
                  isOnline
                    ? "border-emerald-300 bg-emerald-100 text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950 dark:text-emerald-300"
                    : "border-amber-300 bg-amber-100 text-amber-900 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-300"
                }`}
              >
                {isOnline ? "Online" : "Offline"}
                {pendingQueue.length > 0 ? ` (${pendingQueue.length} queued)` : ""}
              </span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-sm">
            <span className="text-slate-300">
              {user.displayName} ({user.orgRole.replace("_", " ")})
            </span>
            <ThemeToggle />
            {user.orgRole === "administrator" && (
              <Link
                href="/admin"
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
              >
                <Settings className="h-3.5 w-3.5 text-amber-400" aria-hidden="true" />
                <span>Admin</span>
              </Link>
            )}
            <button
              type="button"
              onClick={handleSignOut}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
            >
              <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Sign out</span>
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl space-y-6 px-4 py-6">
        {feedback && (
          <div
            role="status"
            className="flex items-center gap-2 rounded-lg border border-emerald-500/50 bg-emerald-950/60 px-4 py-3 text-sm text-emerald-200"
          >
            <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{feedback}</span>
          </div>
        )}
        {error && (
          <div
            role="alert"
            className="flex items-center gap-2 rounded-lg border border-red-500/50 bg-red-950/60 px-4 py-3 text-sm text-red-200"
          >
            <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{error}</span>
          </div>
        )}
        {conflicts.length > 0 && (
          <div
            role="alert"
            className="space-y-2 rounded-lg border border-amber-500/60 bg-amber-950/50 p-4 text-xs text-amber-100"
          >
            <p className="font-semibold">
              Sync Conflict Detected ({conflicts.length} item(s)) - Manual resolution required:
            </p>
            {conflicts.map((c) => (
              <div key={c.id} className="flex flex-wrap items-center justify-between gap-2 rounded bg-slate-950/70 p-2">
                <span>
                  {c.method} {c.url}: {c.conflictDetail}
                </span>
                <button
                  type="button"
                  onClick={async () => {
                    await removeOfflineQueueItem(c.id);
                    setConflicts((prev) => prev.filter((x) => x.id !== c.id));
                    await loadIncidents();
                  }}
                  className="rounded border border-amber-400 px-2 py-1 text-amber-200 hover:bg-amber-900/50"
                >
                  Discard local &amp; reload server
                </button>
              </div>
            ))}
          </div>
        )}

        {/* Operational Dashboard Stats */}
        <DashboardStatsBar />

        {/* Incidents Header */}
        <section aria-label="Active and assigned incidents" className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h1 className="text-lg font-bold text-slate-50">Assigned Incidents</h1>
              <p className="text-xs text-slate-400">
                Restricted incidents are hidden from anyone not explicitly assigned.
              </p>
            </div>
            {canDeclare && (
              <button
                type="button"
                onClick={() => setShowDeclare((v) => !v)}
                className="inline-flex items-center gap-1.5 rounded-lg bg-amber-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-amber-400"
              >
                <Plus className="h-4 w-4" aria-hidden="true" />
                <span>Declare incident</span>
              </button>
            )}
          </div>

          {showDeclare && (
            <form
              onSubmit={handleDeclareIncident}
              className="space-y-4 rounded-xl border border-amber-500/40 bg-slate-900 p-4"
            >
              <h2 className="text-sm font-semibold text-amber-200">Declare New Incident</h2>
              <div className="grid gap-4 md:grid-cols-2">
                <div>
                  <label htmlFor="inc-title" className="mb-1 block text-xs font-medium text-slate-300">
                    Incident title
                  </label>
                  <input
                    id="inc-title"
                    required
                    minLength={3}
                    value={title}
                    onChange={(e) => setTitle(e.target.value)}
                    placeholder="Suspicious privileged token activity on production tenant"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
                  />
                </div>
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label htmlFor="inc-sev" className="mb-1 block text-xs font-medium text-slate-300">
                      Severity
                    </label>
                    <select
                      id="inc-sev"
                      value={severity}
                      onChange={(e) => setSeverity(e.target.value)}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
                    >
                      <option value="sev1_critical">SEV 1: Critical</option>
                      <option value="sev2_high">SEV 2: High</option>
                      <option value="sev3_medium">SEV 3: Medium</option>
                      <option value="sev4_low">SEV 4: Low</option>
                    </select>
                  </div>
                  <div>
                    <label htmlFor="inc-tlp" className="mb-1 block text-xs font-medium text-slate-300">
                      TLP 2.0 Marking
                    </label>
                    <select
                      id="inc-tlp"
                      value={tlpLevel}
                      onChange={(e) => setTlpLevel(e.target.value)}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
                    >
                      <option value="TLP:CLEAR">TLP:CLEAR</option>
                      <option value="TLP:GREEN">TLP:GREEN</option>
                      <option value="TLP:AMBER">TLP:AMBER</option>
                      <option value="TLP:AMBER+STRICT">TLP:AMBER+STRICT</option>
                      <option value="TLP:RED">TLP:RED</option>
                    </select>
                  </div>
                </div>
              </div>

              <div>
                <label htmlFor="inc-summary" className="mb-1 block text-xs font-medium text-slate-300">
                  Initial summary
                </label>
                <textarea
                  id="inc-summary"
                  rows={2}
                  value={summary}
                  onChange={(e) => setSummary(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
                />
              </div>

              <div className="flex flex-wrap gap-6 text-xs text-slate-300">
                <label className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={isRestricted}
                    onChange={(e) => setIsRestricted(e.target.checked)}
                    className="h-4 w-4 rounded border-slate-600 bg-slate-950"
                  />
                  <span>Restricted incident (invisible to unassigned users, AI off by default)</span>
                </label>
                <label className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={isExercise}
                    onChange={(e) => setIsExercise(e.target.checked)}
                    className="h-4 w-4 rounded border-slate-600 bg-slate-950"
                  />
                  <span>Exercise mode (tabletop drill, excluded from live statistics)</span>
                </label>
              </div>

              <div className="flex gap-2">
                <button
                  type="submit"
                  className="rounded-lg bg-amber-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-amber-400"
                >
                  Confirm declaration
                </button>
                <button
                  type="button"
                  onClick={() => setShowDeclare(false)}
                  className="rounded-lg border border-slate-700 px-4 py-2 text-xs text-slate-300 hover:bg-slate-800"
                >
                  Cancel
                </button>
              </div>
            </form>
          )}

          {loading ? (
            <p className="text-sm text-slate-400">Loading incidents...</p>
          ) : incidents.length === 0 ? (
            <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-8 text-center text-sm text-slate-400">
              No incidents assigned to your account.
            </div>
          ) : (
            <div className="grid gap-3">
              {incidents.map((inc) => (
                <article
                  key={inc.id}
                  className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 transition hover:border-slate-700"
                >
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-xs font-semibold text-amber-300">
                          {inc.referenceCode}
                        </span>
                        <SeverityBadge severity={inc.severity} />
                        <TlpBadge level={inc.tlpLevel} />
                        {inc.isRestricted && (
                          <span className="rounded border border-purple-500/60 bg-purple-950/70 px-2 py-0.5 text-xs font-semibold text-purple-200">
                            RESTRICTED
                          </span>
                        )}
                        {inc.isExercise && (
                          <span className="rounded border border-cyan-500/60 bg-cyan-950/70 px-2 py-0.5 text-xs font-semibold text-cyan-200">
                            EXERCISE
                          </span>
                        )}
                      </div>
                      <h3 className="text-base font-semibold text-slate-100">{inc.title}</h3>
                      {inc.summary && <p className="text-xs text-slate-400">{inc.summary}</p>}
                    </div>

                    <div className="text-right">
                      <div className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-sm font-bold text-slate-100">
                        <Clock className="h-4 w-4 text-amber-400" aria-hidden="true" />
                        <span>{formatElapsed(inc.declaredAt)}</span>
                      </div>
                      <p className="mt-1 text-xs text-slate-400">
                        Declared: {formatInTimezone(inc.declaredAt, user.timezone)}
                      </p>
                      <p className="text-xs text-slate-500">
                        Your role: {inc.myRole.replace("_", " ")} | Status: {inc.status}
                      </p>
                    </div>
                  </div>

                  <EvidencePanel
                    incidentId={inc.id}
                    canCollect={
                      inc.myRole === "incident_commander" ||
                      inc.myRole === "responder" ||
                      inc.myRole === "evidence_custodian"
                    }
                    canVerify={
                      inc.myRole === "administrator" ||
                      inc.myRole === "incident_commander" ||
                      inc.myRole === "evidence_custodian" ||
                      inc.myRole === "legal_privacy"
                    }
                  />

                  <IncidentCollaborationPanel
                    incidentId={inc.id}
                    serverOffsetMs={serverOffsetMs}
                    canEdit={
                      inc.myRole === "administrator" ||
                      inc.myRole === "incident_commander" ||
                      inc.myRole === "responder" ||
                      inc.myRole === "scribe"
                    }
                  />
                </article>
              ))}
            </div>
          )}
        </section>
      </main>
    </div>
  );
}
