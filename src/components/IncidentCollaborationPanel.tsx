"use client";

import React, { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  BookOpen,
  Bot,
  CheckSquare,
  Clock,
  Download,
  FileText,
  ListChecks,
  MessageSquare,
  Server,
  ShieldAlert,
} from "lucide-react";
import { RegulatoryClocksPanel } from "./RegulatoryClocksPanel";
import { AiAdvisoryPanel } from "./AiAdvisoryPanel";
import { ReportsAndExportPanel } from "./ReportsAndExportPanel";

interface PlaybookDef {
  id: string;
  slug: string;
  version: number;
  title: string;
  description: string;
  stepsJson: Array<{
    id: string;
    title: string;
    canonicalPhase: string;
    volatilityOrder?: number;
    destructiveWarning?: string;
    plainHelp: string;
    whyItMatters: string;
    fields: Array<{
      key: string;
      label: string;
      type: "text" | "textarea" | "select" | "checkbox";
      required: boolean;
      options?: string[];
    }>;
  }>;
}

interface PlaybookRun {
  id: string;
  playbookVersion: number;
  currentStepId: string;
  playbook: PlaybookDef;
  responses: Array<{
    stepId: string;
    status: string;
    skipReason: string | null;
    dataJson: Record<string, unknown>;
    version: number;
  }>;
}

interface TimelineItem {
  id: string;
  source: string;
  category: string;
  summary: string;
  details: string;
  eventTime: string;
  entryTime: string;
  actorName: string;
}

interface TaskItem {
  id: string;
  title: string;
  status: string;
  assigneeId: string | null;
  assigneeName: string | null;
  dueAt: string | null;
  version: number;
}

interface MemberItem {
  userId: string;
  displayName: string;
  role: string;
}

interface ChatItem {
  id: string;
  body: string;
  isHandover: boolean;
  authorName: string;
  createdAt: string;
}

interface IocItem {
  id: string;
  type: string;
  defangedValue: string;
  tlpLevel: string;
  confidence: number;
  notes: string;
}

interface AssetItem {
  id: string;
  assetName: string;
  assetType: string;
  containmentStatus: string;
  version: number;
}

type TabKey = "playbooks" | "clocks" | "timeline" | "tasks" | "chat" | "iocs" | "assets" | "ai" | "reports";

export function IncidentCollaborationPanel({
  incidentId,
  canEdit,
  serverOffsetMs = 0,
}: {
  incidentId: string;
  canEdit: boolean;
  serverOffsetMs?: number;
}) {
  const [tab, setTab] = useState<TabKey>("playbooks");
  const [availablePlaybooks, setAvailablePlaybooks] = useState<PlaybookDef[]>([]);
  const [runs, setRuns] = useState<PlaybookRun[]>([]);
  const [selectedPlaybookId, setSelectedPlaybookId] = useState("");
  const [stepValues, setStepValues] = useState<Record<string, unknown>>({});
  const [skipReason, setSkipReason] = useState("");
  const [timeline, setTimeline] = useState<TimelineItem[]>([]);
  const [tasksList, setTasksList] = useState<TaskItem[]>([]);
  const [membersList, setMembersList] = useState<MemberItem[]>([]);
  const [pendingApprovals, setPendingApprovals] = useState<
    Array<{
      id: string;
      targetName: string;
      targetEmail: string;
      requestedRole: string;
      requestedBy: string;
    }>
  >([]);
  const [chatList, setChatList] = useState<ChatItem[]>([]);
  const [iocList, setIocList] = useState<IocItem[]>([]);
  const [assetList, setAssetList] = useState<AssetItem[]>([]);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  // Quick add states
  const [newTaskTitle, setNewTaskTitle] = useState("");
  const [newTaskAssigneeId, setNewTaskAssigneeId] = useState("");
  const [newTaskDueAt, setNewTaskDueAt] = useState("");
  const [newChatBody, setNewChatBody] = useState("");
  const [isHandover, setIsHandover] = useState(false);
  const [newIocType, setNewIocType] = useState("domain");
  const [newIocValue, setNewIocValue] = useState("");
  const [newAssetName, setNewAssetName] = useState("");
  const [newAssetType, setNewAssetType] = useState("host");
  const [newTimelineSummary, setNewTimelineSummary] = useState("");

  const loadAll = useCallback(async () => {
    const [pbRes, runsRes, tlRes, tRes, incRes, cRes, iocRes, aRes] = await Promise.all([
      fetch("/api/playbooks"),
      fetch(`/api/incidents/${incidentId}/playbooks`),
      fetch(`/api/incidents/${incidentId}/timeline`),
      fetch(`/api/incidents/${incidentId}/tasks`),
      fetch(`/api/incidents/${incidentId}`),
      fetch(`/api/incidents/${incidentId}/chat`),
      fetch(`/api/incidents/${incidentId}/iocs`),
      fetch(`/api/incidents/${incidentId}/assets`),
    ]);

    if (pbRes.ok) {
      const d = await pbRes.json();
      setAvailablePlaybooks(d.playbooks ?? []);
      if (!selectedPlaybookId && d.playbooks?.[0]?.id) {
        setSelectedPlaybookId(d.playbooks[0].id);
      }
    }
    if (runsRes.ok) setRuns((await runsRes.json()).runs ?? []);
    if (tlRes.ok) setTimeline((await tlRes.json()).entries ?? []);
    if (tRes.ok) setTasksList((await tRes.json()).tasks ?? []);
    if (incRes.ok) setMembersList((await incRes.json()).members ?? []);
    const memRes = await fetch(`/api/incidents/${incidentId}/members`);
    if (memRes.ok) setPendingApprovals((await memRes.json()).pendingApprovals ?? []);
    if (cRes.ok) setChatList((await cRes.json()).messages ?? []);
    if (iocRes.ok) setIocList((await iocRes.json()).iocs ?? []);
    if (aRes.ok) setAssetList((await aRes.json()).assets ?? []);
  }, [incidentId, selectedPlaybookId]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  async function handleStartPlaybook() {
    if (!selectedPlaybookId) return;
    setErr(null);
    const res = await fetch(`/api/incidents/${incidentId}/playbooks`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ playbookId: selectedPlaybookId }),
    });
    if (!res.ok) {
      setErr((await res.json()).error ?? "Could not start playbook.");
      return;
    }
    setMsg("Playbook started and pinned to its current version.");
    await loadAll();
  }

  async function handleStepAction(
    runId: string,
    stepId: string,
    status: "completed" | "skipped",
    expectedVersion?: number
  ) {
    setErr(null);
    const res = await fetch(`/api/incidents/${incidentId}/playbooks/${runId}/steps`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        stepId,
        status,
        skipReason: status === "skipped" ? skipReason : undefined,
        dataJson: stepValues,
        expectedVersion,
        clientUpdatedAt: new Date().toISOString(),
      }),
    });
    const d = await res.json();
    if (!res.ok) {
      setErr(d.error ?? "Step update failed.");
      return;
    }
    setStepValues({});
    setSkipReason("");
    setMsg(`Step ${status}.`);
    await loadAll();
  }

  async function handleSwitchFramework(code: string) {
    setErr(null);
    const res = await fetch(`/api/incidents/${incidentId}/framework`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ frameworkCode: code }),
    });
    if (!res.ok) {
      setErr((await res.json()).error ?? "Framework switch failed.");
      return;
    }
    setMsg(`Framework switched to ${code} via canonical taxonomy mapping.`);
  }

  async function handleAddTask(e: React.FormEvent) {
    e.preventDefault();
    setErr(null);
    const res = await fetch(`/api/incidents/${incidentId}/tasks`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        title: newTaskTitle,
        assigneeId: newTaskAssigneeId || undefined,
        dueAt: newTaskDueAt ? new Date(newTaskDueAt).toISOString() : undefined,
      }),
    });
    if (res.ok) {
      setNewTaskTitle("");
      setNewTaskAssigneeId("");
      setNewTaskDueAt("");
      await loadAll();
    } else {
      setErr((await res.json()).error ?? "Failed to create task.");
    }
  }

  async function handleUpdateTask(
    task: TaskItem,
    patch: { status?: string; assigneeId?: string | null }
  ) {
    setErr(null);
    const res = await fetch(`/api/incidents/${incidentId}/tasks`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        taskId: task.id,
        version: task.version,
        ...patch,
      }),
    });
    if (!res.ok) {
      setErr((await res.json()).error ?? "Failed to update task.");
      return;
    }
    await loadAll();
  }

  async function handlePostChat(e: React.FormEvent) {
    e.preventDefault();
    const res = await fetch(`/api/incidents/${incidentId}/chat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ body: newChatBody, isHandover }),
    });
    if (res.ok) {
      setNewChatBody("");
      setIsHandover(false);
      await loadAll();
    }
  }

  async function handleAddIoc(e: React.FormEvent) {
    e.preventDefault();
    const res = await fetch(`/api/incidents/${incidentId}/iocs`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ type: newIocType, value: newIocValue }),
    });
    if (res.ok) {
      setNewIocValue("");
      await loadAll();
    }
  }

  async function handleAddAsset(e: React.FormEvent) {
    e.preventDefault();
    const res = await fetch(`/api/incidents/${incidentId}/assets`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ assetName: newAssetName, assetType: newAssetType }),
    });
    if (res.ok) {
      setNewAssetName("");
      await loadAll();
    }
  }

  async function handleAddTimeline(e: React.FormEvent) {
    e.preventDefault();
    const res = await fetch(`/api/incidents/${incidentId}/timeline`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        summary: newTimelineSummary,
        eventTime: new Date().toISOString(),
      }),
    });
    if (res.ok) {
      setNewTimelineSummary("");
      await loadAll();
    }
  }

  const tabs: Array<{ key: TabKey; label: string; Icon: React.ComponentType<{ className?: string }> }> = [
    { key: "playbooks", label: "Playbooks", Icon: BookOpen },
    { key: "clocks", label: "Regulatory Clocks", Icon: Clock },
    { key: "timeline", label: "Timeline", Icon: ListChecks },
    { key: "tasks", label: "Tasks", Icon: CheckSquare },
    { key: "chat", label: "Chat & Handover", Icon: MessageSquare },
    { key: "iocs", label: "IOCs", Icon: ShieldAlert },
    { key: "assets", label: "Assets", Icon: Server },
    { key: "ai", label: "AI Advisory", Icon: Bot },
    { key: "reports", label: "Reports & Export", Icon: FileText },
  ];

  return (
    <div className="mt-4 space-y-3 border-t border-slate-800 pt-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap gap-1.5" role="tablist">
          {tabs.map(({ key, label, Icon }) => (
            <button
              key={key}
              type="button"
              role="tab"
              aria-selected={tab === key}
              onClick={() => setTab(key)}
              className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium transition ${
                tab === key
                  ? "bg-amber-500 text-slate-950"
                  : "border border-slate-700 bg-slate-900 text-slate-300 hover:bg-slate-800"
              }`}
            >
              <Icon className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{label}</span>
            </button>
          ))}
        </div>

        {canEdit && (
          <select
            aria-label="Switch response framework"
            defaultValue=""
            onChange={(e) => {
              if (e.target.value) handleSwitchFramework(e.target.value);
            }}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-slate-200"
          >
            <option value="" disabled>
              Switch framework...
            </option>
            <option value="nist_800_61_r3">NIST SP 800-61 Rev. 3</option>
            <option value="sans_picerl">SANS PICERL</option>
            <option value="iso_27035">ISO/IEC 27035</option>
            <option value="cisa">CISA Playbooks</option>
            <option value="custom">Custom Framework</option>
          </select>
        )}
      </div>

      {err && (
        <div role="alert" className="rounded border border-red-500/50 bg-red-950/60 p-2 text-xs text-red-200">
          {err}
        </div>
      )}
      {msg && (
        <div role="status" className="rounded border border-emerald-500/50 bg-emerald-950/60 p-2 text-xs text-emerald-200">
          {msg}
        </div>
      )}

      {tab === "playbooks" && (
        <div className="space-y-3 text-xs">
          {canEdit && (
            <div className="flex flex-wrap gap-2">
              <select
                value={selectedPlaybookId}
                onChange={(e) => setSelectedPlaybookId(e.target.value)}
                className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
              >
                {availablePlaybooks.map((pb) => (
                  <option key={pb.id} value={pb.id}>
                    {pb.title} (v{pb.version})
                  </option>
                ))}
              </select>
              <button
                type="button"
                onClick={handleStartPlaybook}
                className="rounded bg-amber-500 px-3 py-1.5 font-semibold text-slate-950 hover:bg-amber-400"
              >
                Start playbook
              </button>
            </div>
          )}

          {runs.length === 0 && (
            <div className="rounded-lg border border-slate-800 bg-slate-950 p-3 text-slate-400">
              No playbook started for this incident yet.
              {canEdit
                ? " Select a playbook above and click Start playbook."
                : " Only Incident Commanders, Responders, or Scribes can start a playbook."}
            </div>
          )}

          {runs.map((run) => {
            const activeStep =
              run.playbook.stepsJson.find((s) => s.id === run.currentStepId) ??
              run.playbook.stepsJson[0];
            const existingResp = run.responses.find((r) => r.stepId === activeStep?.id);
            return (
              <div key={run.id} className="rounded-lg border border-slate-800 bg-slate-950 p-3 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-amber-300">
                    {run.playbook.title} (Pinned v{run.playbookVersion})
                  </span>
                  <span className="text-slate-400">
                    {run.responses.filter((r) => r.status !== "pending").length} /{" "}
                    {run.playbook.stepsJson.length} steps
                  </span>
                </div>

                {activeStep && (
                  <div className="space-y-2 border-t border-slate-800 pt-2">
                    <p className="font-semibold text-slate-100">{activeStep.title}</p>
                    {activeStep.destructiveWarning && (
                      <div className="flex items-start gap-2 rounded border border-red-500/60 bg-red-950/60 p-2 text-red-200">
                        <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
                        <span>{activeStep.destructiveWarning}</span>
                      </div>
                    )}
                    <p className="text-slate-300">{activeStep.plainHelp}</p>
                    <p className="text-slate-400">
                      <strong>Why this matters:</strong> {activeStep.whyItMatters}
                    </p>

                    {activeStep.fields.map((f) => (
                      <div key={f.key}>
                        <label className="mb-1 block text-slate-300">
                          {f.label} {f.required ? "*" : ""}
                        </label>
                        {f.type === "select" ? (
                          <select
                            value={String(stepValues[f.key] ?? "")}
                            onChange={(e) =>
                              setStepValues((prev) => ({ ...prev, [f.key]: e.target.value }))
                            }
                            className="w-full rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-100"
                          >
                            <option value="">Select...</option>
                            {(f.options ?? []).map((opt) => (
                              <option key={opt} value={opt}>
                                {opt}
                              </option>
                            ))}
                          </select>
                        ) : f.type === "checkbox" ? (
                          <input
                            type="checkbox"
                            checked={Boolean(stepValues[f.key])}
                            onChange={(e) =>
                              setStepValues((prev) => ({ ...prev, [f.key]: e.target.checked }))
                            }
                          />
                        ) : (
                          <input
                            type="text"
                            value={String(stepValues[f.key] ?? "")}
                            onChange={(e) =>
                              setStepValues((prev) => ({ ...prev, [f.key]: e.target.value }))
                            }
                            className="w-full rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-100"
                          />
                        )}
                      </div>
                    ))}

                    {canEdit && (
                      <div className="flex flex-wrap items-center gap-2 pt-1">
                        <button
                          type="button"
                          onClick={() =>
                            handleStepAction(run.id, activeStep.id, "completed", existingResp?.version)
                          }
                          className="rounded bg-emerald-500 px-3 py-1 font-semibold text-slate-950 hover:bg-emerald-400"
                        >
                          Complete step
                        </button>
                        <input
                          type="text"
                          placeholder="Mandatory skip reason"
                          value={skipReason}
                          onChange={(e) => setSkipReason(e.target.value)}
                          className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-100"
                        />
                        <button
                          type="button"
                          onClick={() =>
                            handleStepAction(run.id, activeStep.id, "skipped", existingResp?.version)
                          }
                          className="rounded border border-slate-700 px-3 py-1 text-slate-300 hover:bg-slate-800"
                        >
                          Skip step
                        </button>
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {tab === "clocks" && (
        <RegulatoryClocksPanel
          incidentId={incidentId}
          canEdit={canEdit}
          serverOffsetMs={serverOffsetMs}
        />
      )}

      {tab === "ai" && <AiAdvisoryPanel incidentId={incidentId} />}

      {tab === "reports" && (
        <ReportsAndExportPanel incidentId={incidentId} canEdit={canEdit} />
      )}

      {tab === "timeline" && (
        <div className="space-y-2 text-xs">
          {canEdit && (
            <form onSubmit={handleAddTimeline} className="flex gap-2">
              <input
                required
                placeholder="Record manual timeline observation..."
                value={newTimelineSummary}
                onChange={(e) => setNewTimelineSummary(e.target.value)}
                className="flex-1 rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
              />
              <button
                type="submit"
                className="rounded bg-amber-500 px-3 py-1.5 font-semibold text-slate-950"
              >
                Add entry
              </button>
            </form>
          )}
          <div className="max-h-56 space-y-1 overflow-y-auto">
            {timeline.map((t) => (
              <div key={t.id} className="rounded border border-slate-800 bg-slate-950 px-2.5 py-1.5">
                <span className="font-mono text-[11px] text-amber-300">{t.eventTime}</span>{" "}
                <span className="rounded bg-slate-800 px-1 text-[10px] uppercase">{t.source}</span>{" "}
                <strong className="text-slate-100">{t.summary}</strong>{" "}
                <span className="text-slate-400">({t.actorName})</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === "tasks" && (
        <div className="space-y-2 text-xs">
          {canEdit && (
            <form onSubmit={handleAddTask} className="flex flex-wrap gap-2">
              <input
                required
                placeholder="New response task..."
                value={newTaskTitle}
                onChange={(e) => setNewTaskTitle(e.target.value)}
                className="min-w-48 flex-1 rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
              />
              <select
                aria-label="Assign task to responder"
                value={newTaskAssigneeId}
                onChange={(e) => setNewTaskAssigneeId(e.target.value)}
                className="rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-slate-100"
              >
                <option value="">Unassigned</option>
                {membersList.map((m) => (
                  <option key={m.userId} value={m.userId}>
                    {m.displayName} ({m.role.replace("_", " ")})
                  </option>
                ))}
              </select>
              <input
                type="datetime-local"
                aria-label="Task due time"
                value={newTaskDueAt}
                onChange={(e) => setNewTaskDueAt(e.target.value)}
                className="rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-slate-100"
              />
              <button type="submit" className="rounded bg-amber-500 px-3 py-1.5 font-semibold text-slate-950">
                Add task
              </button>
            </form>
          )}
          <div className="space-y-2">
            <h3 className="font-semibold text-slate-200">Pending Role Approvals</h3>
            {pendingApprovals.length === 0 ? (
              <p className="text-slate-500">No pending role approvals.</p>
            ) : (
              pendingApprovals.map((ap) => (
                <div
                  key={ap.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded border border-amber-500/40 bg-slate-950 px-2.5 py-2"
                >
                  <div>
                    <span className="font-medium text-slate-100">{ap.targetName}</span>{" "}
                    <span className="text-slate-400">({ap.targetEmail})</span>
                    <p className="text-[11px] text-amber-300">
                      Requested role: {ap.requestedRole.replace("_", " ")}
                    </p>
                  </div>
                  <div className="flex gap-2">
                    <button
                      type="button"
                      onClick={async () => {
                        const res = await fetch(`/api/incidents/${incidentId}/members`, {
                          method: "PATCH",
                          headers: { "Content-Type": "application/json" },
                          body: JSON.stringify({ approvalId: ap.id, decision: "approve" }),
                        });
                        if (res.ok) await loadAll();
                      }}
                      className="rounded bg-emerald-700 px-2 py-1 text-[11px] font-medium text-white hover:bg-emerald-600"
                    >
                      Approve
                    </button>
                    <button
                      type="button"
                      onClick={async () => {
                        const res = await fetch(`/api/incidents/${incidentId}/members`, {
                          method: "PATCH",
                          headers: { "Content-Type": "application/json" },
                          body: JSON.stringify({ approvalId: ap.id, decision: "reject" }),
                        });
                        if (res.ok) await loadAll();
                      }}
                      className="rounded border border-red-500/50 px-2 py-1 text-[11px] text-red-200 hover:bg-red-950"
                    >
                      Reject
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>

          {tasksList.map((t) => (
            <div key={t.id} className="flex flex-wrap items-center justify-between gap-2 rounded border border-slate-800 bg-slate-950 px-2.5 py-2">
              <div>
                <span className="font-medium text-slate-100">{t.title}</span>
                {t.dueAt && (
                  <p className="text-[11px] text-slate-400">
                    Due: {new Date(t.dueAt).toLocaleString("en-GB")}
                  </p>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {canEdit ? (
                  <>
                    <select
                      aria-label={`Assignee for ${t.title}`}
                      value={t.assigneeId ?? ""}
                      onChange={(e) =>
                        handleUpdateTask(t, { assigneeId: e.target.value || null })
                      }
                      className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-200"
                    >
                      <option value="">Unassigned</option>
                      {membersList.map((m) => (
                        <option key={m.userId} value={m.userId}>
                          {m.displayName}
                        </option>
                      ))}
                    </select>
                    <select
                      aria-label={`Status for ${t.title}`}
                      value={t.status}
                      onChange={(e) => handleUpdateTask(t, { status: e.target.value })}
                      className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-200"
                    >
                      <option value="open">open</option>
                      <option value="in_progress">in_progress</option>
                      <option value="done">done</option>
                      <option value="blocked">blocked</option>
                    </select>
                  </>
                ) : (
                  <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300">
                    {t.assigneeName ?? "Unassigned"} | {t.status}
                  </span>
                )}
              </div>
            </div>
          ))}
        </div>
      )}

      {tab === "chat" && (
        <div className="space-y-2 text-xs">
          <form onSubmit={handlePostChat} className="space-y-2">
            <div className="flex gap-2">
              <input
                required
                placeholder="Post to incident record (use @name to mention)..."
                value={newChatBody}
                onChange={(e) => setNewChatBody(e.target.value)}
                className="flex-1 rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
              />
              <button type="submit" className="rounded bg-amber-500 px-3 py-1.5 font-semibold text-slate-950">
                Send
              </button>
            </div>
            <label className="flex items-center gap-2 text-slate-300">
              <input
                type="checkbox"
                checked={isHandover}
                onChange={(e) => setIsHandover(e.target.checked)}
              />
              <span>Mark as shift handover note</span>
            </label>
          </form>
          <div className="max-h-56 space-y-1 overflow-y-auto">
            {chatList.map((c) => (
              <div key={c.id} className="rounded border border-slate-800 bg-slate-950 px-2.5 py-1.5">
                <span className="font-semibold text-amber-300">{c.authorName}</span>
                {c.isHandover && (
                  <span className="ml-2 rounded bg-cyan-950 px-1.5 py-0.5 text-[10px] text-cyan-200">
                    HANDOVER
                  </span>
                )}
                <p className="text-slate-200">{c.body}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === "iocs" && (
        <div className="space-y-2 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            {canEdit && (
              <form onSubmit={handleAddIoc} className="flex flex-wrap gap-2">
                <select
                  value={newIocType}
                  onChange={(e) => setNewIocType(e.target.value)}
                  className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-slate-100"
                >
                  <option value="domain">Domain</option>
                  <option value="ipv4">IPv4</option>
                  <option value="url">URL</option>
                  <option value="sha256">SHA-256</option>
                  <option value="email">Email</option>
                </select>
                <input
                  required
                  placeholder="evil.example.com"
                  value={newIocValue}
                  onChange={(e) => setNewIocValue(e.target.value)}
                  className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1 text-slate-100"
                />
                <button type="submit" className="rounded bg-amber-500 px-3 py-1 font-semibold text-slate-950">
                  Add IOC
                </button>
              </form>
            )}
            <div className="flex gap-2">
              <a
                href={`/api/incidents/${incidentId}/iocs?format=csv`}
                className="inline-flex items-center gap-1 rounded border border-slate-700 px-2.5 py-1 text-slate-200 hover:bg-slate-800"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                <span>CSV</span>
              </a>
              <a
                href={`/api/incidents/${incidentId}/iocs?format=stix`}
                className="inline-flex items-center gap-1 rounded border border-slate-700 px-2.5 py-1 text-slate-200 hover:bg-slate-800"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                <span>STIX 2.1</span>
              </a>
            </div>
          </div>
          {iocList.map((i) => (
            <div key={i.id} className="rounded border border-slate-800 bg-slate-950 px-2.5 py-1.5 font-mono">
              <span className="text-amber-300">[{i.type}]</span> {i.defangedValue} ({i.tlpLevel})
            </div>
          ))}
        </div>
      )}

      {tab === "assets" && (
        <div className="space-y-2 text-xs">
          {canEdit && (
            <form onSubmit={handleAddAsset} className="flex flex-wrap gap-2">
              <select
                value={newAssetType}
                onChange={(e) => setNewAssetType(e.target.value)}
                className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-slate-100"
              >
                <option value="host">Host</option>
                <option value="account">Account</option>
                <option value="cloud_tenant">Cloud tenant</option>
                <option value="application">Application</option>
                <option value="device">Device</option>
              </select>
              <input
                required
                placeholder="web-prod-01.internal"
                value={newAssetName}
                onChange={(e) => setNewAssetName(e.target.value)}
                className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1 text-slate-100"
              />
              <button type="submit" className="rounded bg-amber-500 px-3 py-1 font-semibold text-slate-950">
                Add asset
              </button>
            </form>
          )}
          {assetList.map((a) => (
            <div key={a.id} className="flex items-center justify-between rounded border border-slate-800 bg-slate-950 px-2.5 py-1.5">
              <span>
                <strong className="text-slate-100">{a.assetName}</strong> ({a.assetType})
              </span>
              <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300">
                {a.containmentStatus}
              </span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
