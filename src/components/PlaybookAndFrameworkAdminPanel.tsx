"use client";

import React, { useCallback, useEffect, useState } from "react";
import {
  ArrowDown,
  ArrowUp,
  BookOpen,
  CheckCircle2,
  Layers,
  Plus,
  ShieldAlert,
  Trash2,
} from "lucide-react";

type CanonicalPhase =
  | "preparation"
  | "detection"
  | "containment"
  | "eradication"
  | "recovery"
  | "lessons";

const CANONICAL_PHASES: Array<{ value: CanonicalPhase; label: string }> = [
  { value: "preparation", label: "Preparation" },
  { value: "detection", label: "Detection & Identification" },
  { value: "containment", label: "Containment" },
  { value: "eradication", label: "Eradication" },
  { value: "recovery", label: "Recovery" },
  { value: "lessons", label: "Post-Incident / Lessons" },
];

interface PlaybookFieldDef {
  key: string;
  label: string;
  type: "text" | "textarea" | "select" | "checkbox";
  required: boolean;
  options?: string[];
}

interface PlaybookStepDef {
  id: string;
  title: string;
  canonicalPhase: CanonicalPhase;
  volatilityOrder?: number;
  destructiveWarning?: string;
  plainHelp: string;
  whyItMatters: string;
  fields: PlaybookFieldDef[];
}

interface PlaybookRow {
  id: string;
  slug: string;
  version: number;
  title: string;
  incidentType: string;
  description: string;
  stepsJson: PlaybookStepDef[];
}

interface FrameworkPhaseDef {
  key: string;
  label: string;
  canonicalPhase: CanonicalPhase;
  order: number;
}

interface FrameworkRow {
  id: string;
  code: string;
  name: string;
  description: string;
  phasesJson: FrameworkPhaseDef[];
  isDefault: boolean;
}

export function PlaybookAndFrameworkAdminPanel() {
  const [playbooksList, setPlaybooksList] = useState<PlaybookRow[]>([]);
  const [frameworksList, setFrameworksList] = useState<FrameworkRow[]>([]);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  // Visual Playbook editor state
  const [pbMode, setPbMode] = useState<"visual" | "json">("visual");
  const [pbSlug, setPbSlug] = useState("");
  const [pbTitle, setPbTitle] = useState("");
  const [pbType, setPbType] = useState("");
  const [pbDesc, setPbDesc] = useState("");
  const [pbSteps, setPbSteps] = useState<PlaybookStepDef[]>([]);
  const [pbJsonText, setPbJsonText] = useState("[]");

  // Visual Framework editor state
  const [fwMode, setFwMode] = useState<"visual" | "json">("visual");
  const [fwCode, setFwCode] = useState("");
  const [fwName, setFwName] = useState("");
  const [fwDesc, setFwDesc] = useState("");
  const [fwPhases, setFwPhases] = useState<FrameworkPhaseDef[]>([]);
  const [fwJsonText, setFwJsonText] = useState("[]");
  const [fwDefault, setFwDefault] = useState(false);

  const selectPlaybook = useCallback((pb: PlaybookRow) => {
    setPbSlug(pb.slug);
    setPbTitle(pb.title);
    setPbType(pb.incidentType);
    setPbDesc(pb.description);
    setPbSteps(pb.stepsJson ?? []);
    setPbJsonText(JSON.stringify(pb.stepsJson ?? [], null, 2));
  }, []);

  const selectFramework = useCallback((fw: FrameworkRow) => {
    setFwCode(fw.code);
    setFwName(fw.name);
    setFwDesc(fw.description);
    setFwPhases(fw.phasesJson ?? []);
    setFwJsonText(JSON.stringify(fw.phasesJson ?? [], null, 2));
    setFwDefault(fw.isDefault);
  }, []);

  const loadAll = useCallback(async () => {
    const [pbRes, fwRes] = await Promise.all([
      fetch("/api/playbooks"),
      fetch("/api/frameworks"),
    ]);
    if (pbRes.ok) {
      const pbs: PlaybookRow[] = (await pbRes.json()).playbooks ?? [];
      setPlaybooksList(pbs);
      if (pbs[0] && !pbSlug) selectPlaybook(pbs[0]);
    }
    if (fwRes.ok) {
      const fws: FrameworkRow[] = (await fwRes.json()).frameworks ?? [];
      setFrameworksList(fws);
      if (fws[0] && !fwCode) selectFramework(fws[0]);
    }
  }, [pbSlug, fwCode, selectPlaybook, selectFramework]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  function addStep() {
    setPbSteps((prev) => [
      ...prev,
      {
        id: `step-${Date.now().toString(36)}`,
        title: "New Response Step",
        canonicalPhase: "containment",
        plainHelp: "Describe what the responder should do in plain language.",
        whyItMatters: "Explain why this step matters.",
        fields: [{ key: "notes", label: "Responder notes", type: "textarea", required: true }],
      },
    ]);
  }

  function moveStep(idx: number, dir: -1 | 1) {
    const target = idx + dir;
    if (target < 0 || target >= pbSteps.length) return;
    setPbSteps((prev) => {
      const next = [...prev];
      const [item] = next.splice(idx, 1);
      next.splice(target, 0, item!);
      return next;
    });
  }

  function updateStep(idx: number, patch: Partial<PlaybookStepDef>) {
    setPbSteps((prev) => prev.map((s, i) => (i === idx ? { ...s, ...patch } : s)));
  }

  function addField(stepIdx: number) {
    setPbSteps((prev) =>
      prev.map((s, i) =>
        i === stepIdx
          ? {
              ...s,
              fields: [
                ...s.fields,
                {
                  key: `field_${s.fields.length + 1}`,
                  label: "New field",
                  type: "text",
                  required: false,
                },
              ],
            }
          : s
      )
    );
  }

  function updateField(stepIdx: number, fieldIdx: number, patch: Partial<PlaybookFieldDef>) {
    setPbSteps((prev) =>
      prev.map((s, i) =>
        i === stepIdx
          ? {
              ...s,
              fields: s.fields.map((f, j) => (j === fieldIdx ? { ...f, ...patch } : f)),
            }
          : s
      )
    );
  }

  function removeField(stepIdx: number, fieldIdx: number) {
    setPbSteps((prev) =>
      prev.map((s, i) =>
        i === stepIdx ? { ...s, fields: s.fields.filter((_, j) => j !== fieldIdx) } : s
      )
    );
  }

  function addFrameworkPhase() {
    setFwPhases((prev) => [
      ...prev,
      {
        key: `phase_${prev.length + 1}`,
        label: "New Phase",
        canonicalPhase: "containment",
        order: prev.length + 1,
      },
    ]);
  }

  function moveFrameworkPhase(idx: number, dir: -1 | 1) {
    const target = idx + dir;
    if (target < 0 || target >= fwPhases.length) return;
    setFwPhases((prev) => {
      const next = [...prev];
      const [item] = next.splice(idx, 1);
      next.splice(target, 0, item!);
      return next.map((p, i) => ({ ...p, order: i + 1 }));
    });
  }

  function togglePbMode(nextMode: "visual" | "json") {
    setErr(null);
    if (nextMode === "json") {
      setPbJsonText(JSON.stringify(pbSteps, null, 2));
      setPbMode("json");
    } else {
      try {
        const parsed = JSON.parse(pbJsonText) as PlaybookStepDef[];
        setPbSteps(parsed);
        setPbMode("visual");
      } catch {
        setErr("Fix invalid Playbook JSON before switching to Plain English view.");
      }
    }
  }

  function toggleFwMode(nextMode: "visual" | "json") {
    setErr(null);
    if (nextMode === "json") {
      setFwJsonText(JSON.stringify(fwPhases, null, 2));
      setFwMode("json");
    } else {
      try {
        const parsed = JSON.parse(fwJsonText) as FrameworkPhaseDef[];
        setFwPhases(parsed);
        setFwMode("visual");
      } catch {
        setErr("Fix invalid Framework JSON before switching to Plain English view.");
      }
    }
  }

  async function handlePublishPlaybook(e: React.FormEvent) {
    e.preventDefault();
    setErr(null);
    setMsg(null);
    let stepsToSave = pbSteps;
    if (pbMode === "json") {
      try {
        stepsToSave = JSON.parse(pbJsonText) as PlaybookStepDef[];
      } catch {
        setErr("Playbook JSON is invalid.");
        return;
      }
    }
    const res = await fetch("/api/playbooks", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        slug: pbSlug.trim(),
        title: pbTitle.trim(),
        incidentType: pbType.trim(),
        description: pbDesc.trim(),
        stepsJson: stepsToSave,
      }),
    });
    const d = await res.json();
    if (!res.ok) {
      setErr(d.error ?? "Failed to publish playbook version.");
      return;
    }
    setMsg(
      `Published ${d.playbook.title} v${d.playbook.version} (existing incidents remain pinned to their starting version).`
    );
    await loadAll();
  }

  async function handleSaveFramework(e: React.FormEvent) {
    e.preventDefault();
    setErr(null);
    setMsg(null);
    let sourcePhases = fwPhases;
    if (fwMode === "json") {
      try {
        sourcePhases = JSON.parse(fwJsonText) as FrameworkPhaseDef[];
      } catch {
        setErr("Framework JSON is invalid.");
        return;
      }
    }
    const ordered = sourcePhases.map((p, i) => ({ ...p, order: i + 1 }));
    const res = await fetch("/api/frameworks", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        code: fwCode.trim(),
        name: fwName.trim(),
        description: fwDesc.trim(),
        phasesJson: ordered,
        isDefault: fwDefault,
      }),
    });
    const d = await res.json();
    if (!res.ok) {
      setErr(d.error ?? "Failed to save framework.");
      return;
    }
    setMsg(`Saved framework ${d.framework.name}.`);
    await loadAll();
  }

  return (
    <section
      aria-label="Playbook and Framework Administration"
      className="space-y-4 text-xs"
    >
      {err && (
        <div role="alert" className="flex items-center gap-2 rounded border border-red-500/50 bg-red-950/60 p-2 text-red-200">
          <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{err}</span>
        </div>
      )}
      {msg && (
        <div role="status" className="flex items-center gap-2 rounded border border-emerald-500/50 bg-emerald-950/60 p-2 text-emerald-200">
          <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{msg}</span>
        </div>
      )}

      <div className="grid gap-4 lg:grid-cols-2">
        {/* Visual Playbook Editor */}
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-200">
              <BookOpen className="h-4 w-4 text-amber-400" aria-hidden="true" />
              <span>Playbook Editor (Versioned)</span>
            </div>
            <div className="flex items-center gap-2">
              <select
                aria-label="Load playbook to edit"
                value={pbSlug}
                onChange={(e) => {
                  const found = playbooksList.find((p) => p.slug === e.target.value);
                  if (found) selectPlaybook(found);
                }}
                className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-slate-100"
              >
                {playbooksList.map((p) => (
                  <option key={p.id} value={p.slug}>
                    {p.title} (v{p.version})
                  </option>
                ))}
              </select>
              <button
                type="button"
                onClick={() => {
                  setPbSlug(`custom-${Date.now().toString(36)}`);
                  setPbTitle("New Custom Playbook");
                  setPbType("custom");
                  setPbDesc("Organisation-specific guided response playbook.");
                  setPbSteps([]);
                  addStep();
                }}
                className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-800 px-2 py-1 text-slate-200 hover:bg-slate-700"
              >
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                <span>New</span>
              </button>
            </div>
          </div>

          <form onSubmit={handlePublishPlaybook} className="space-y-3">
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="mb-1 block text-slate-400">Slug (lowercase, hyphens)</label>
                <input
                  required
                  value={pbSlug}
                  onChange={(e) => setPbSlug(e.target.value)}
                  className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
                />
              </div>
              <div>
                <label className="mb-1 block text-slate-400">Incident type</label>
                <input
                  required
                  value={pbType}
                  onChange={(e) => setPbType(e.target.value)}
                  className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
                />
              </div>
            </div>
            <div>
              <label className="mb-1 block text-slate-400">Playbook title</label>
              <input
                required
                value={pbTitle}
                onChange={(e) => setPbTitle(e.target.value)}
                className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
              />
            </div>
            <div>
              <label className="mb-1 block text-slate-400">Description</label>
              <input
                required
                value={pbDesc}
                onChange={(e) => setPbDesc(e.target.value)}
                className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
              />
            </div>

            <div className="space-y-2 border-t border-slate-800 pt-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-slate-200">
                  Response Steps ({pbSteps.length})
                </span>
                <div className="flex items-center gap-1.5">
                  <div className="inline-flex rounded border border-slate-700 bg-slate-950 p-0.5">
                    <button
                      type="button"
                      onClick={() => togglePbMode("visual")}
                      className={`rounded px-2 py-0.5 text-[11px] font-medium ${
                        pbMode === "visual"
                          ? "bg-amber-500 text-slate-950"
                          : "text-slate-300 hover:text-slate-100"
                      }`}
                    >
                      Plain English
                    </button>
                    <button
                      type="button"
                      onClick={() => togglePbMode("json")}
                      className={`rounded px-2 py-0.5 text-[11px] font-medium ${
                        pbMode === "json"
                          ? "bg-amber-500 text-slate-950"
                          : "text-slate-300 hover:text-slate-100"
                      }`}
                    >
                      JSON
                    </button>
                  </div>
                  {pbMode === "visual" && (
                    <button
                      type="button"
                      onClick={addStep}
                      className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-800 px-2 py-1 text-slate-200 hover:bg-slate-700"
                    >
                      <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>Add step</span>
                    </button>
                  )}
                </div>
              </div>

              {pbMode === "json" ? (
                <textarea
                  rows={12}
                  value={pbJsonText}
                  onChange={(e) => setPbJsonText(e.target.value)}
                  className="w-full rounded border border-slate-700 bg-slate-950 p-2 font-mono text-[11px] text-slate-100"
                />
              ) : (
              <div className="max-h-96 space-y-2.5 overflow-y-auto pr-1">
                {pbSteps.map((step, sIdx) => (
                  <div
                    key={step.id}
                    className="space-y-2 rounded-lg border border-slate-800 bg-slate-950 p-3"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[11px] text-amber-300">
                        Step {sIdx + 1}
                      </span>
                      <div className="flex items-center gap-1">
                        <button
                          type="button"
                          onClick={() => moveStep(sIdx, -1)}
                          aria-label="Move step up"
                          className="rounded border border-slate-700 p-1 text-slate-300 hover:bg-slate-800"
                        >
                          <ArrowUp className="h-3 w-3" />
                        </button>
                        <button
                          type="button"
                          onClick={() => moveStep(sIdx, 1)}
                          aria-label="Move step down"
                          className="rounded border border-slate-700 p-1 text-slate-300 hover:bg-slate-800"
                        >
                          <ArrowDown className="h-3 w-3" />
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            setPbSteps((prev) => prev.filter((_, i) => i !== sIdx))
                          }
                          aria-label="Remove step"
                          className="rounded border border-red-500/50 p-1 text-red-300 hover:bg-red-950"
                        >
                          <Trash2 className="h-3 w-3" />
                        </button>
                      </div>
                    </div>

                    <div className="grid gap-2 sm:grid-cols-2">
                      <input
                        required
                        placeholder="Step title"
                        value={step.title}
                        onChange={(e) => updateStep(sIdx, { title: e.target.value })}
                        className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-100"
                      />
                      <select
                        value={step.canonicalPhase}
                        onChange={(e) =>
                          updateStep(sIdx, {
                            canonicalPhase: e.target.value as CanonicalPhase,
                          })
                        }
                        className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-100"
                      >
                        {CANONICAL_PHASES.map((cp) => (
                          <option key={cp.value} value={cp.value}>
                            {cp.label}
                          </option>
                        ))}
                      </select>
                    </div>

                    <input
                      required
                      placeholder="Plain-language help"
                      value={step.plainHelp}
                      onChange={(e) => updateStep(sIdx, { plainHelp: e.target.value })}
                      className="w-full rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-100"
                    />
                    <input
                      required
                      placeholder="Why this matters"
                      value={step.whyItMatters}
                      onChange={(e) => updateStep(sIdx, { whyItMatters: e.target.value })}
                      className="w-full rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-100"
                    />
                    <input
                      placeholder="Destructive action warning (optional, e.g. Do not reboot)"
                      value={step.destructiveWarning ?? ""}
                      onChange={(e) =>
                        updateStep(sIdx, {
                          destructiveWarning: e.target.value || undefined,
                        })
                      }
                      className="w-full rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-100"
                    />

                    {/* Fields */}
                    <div className="space-y-1.5 border-t border-slate-800 pt-2">
                      <div className="flex items-center justify-between">
                        <span className="text-[11px] text-slate-400">
                          Step Fields ({step.fields.length})
                        </span>
                        <button
                          type="button"
                          onClick={() => addField(sIdx)}
                          className="rounded border border-slate-700 px-2 py-0.5 text-[11px] text-slate-300 hover:bg-slate-800"
                        >
                          + Add field
                        </button>
                      </div>
                      {step.fields.map((f, fIdx) => (
                        <div key={fIdx} className="flex flex-wrap items-center gap-1.5">
                          <input
                            placeholder="Label"
                            value={f.label}
                            onChange={(e) =>
                              updateField(sIdx, fIdx, {
                                label: e.target.value,
                                key:
                                  f.key ||
                                  e.target.value.toLowerCase().replace(/[^a-z0-9]+/g, "_"),
                              })
                            }
                            className="flex-1 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-100"
                          />
                          <select
                            value={f.type}
                            onChange={(e) =>
                              updateField(sIdx, fIdx, {
                                type: e.target.value as PlaybookFieldDef["type"],
                              })
                            }
                            className="rounded border border-slate-700 bg-slate-900 px-1.5 py-1 text-[11px] text-slate-100"
                          >
                            <option value="text">Text</option>
                            <option value="textarea">Long text</option>
                            <option value="select">Dropdown</option>
                            <option value="checkbox">Checkbox</option>
                          </select>
                          {f.type === "select" && (
                            <input
                              placeholder="Options (comma separated)"
                              value={(f.options ?? []).join(",")}
                              onChange={(e) =>
                                updateField(sIdx, fIdx, {
                                  options: e.target.value
                                    .split(",")
                                    .map((x) => x.trim())
                                    .filter(Boolean),
                                })
                              }
                              className="w-36 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-100"
                            />
                          )}
                          <label className="flex items-center gap-1 text-[11px] text-slate-300">
                            <input
                              type="checkbox"
                              checked={f.required}
                              onChange={(e) =>
                                updateField(sIdx, fIdx, { required: e.target.checked })
                              }
                            />
                            <span>Req</span>
                          </label>
                          <button
                            type="button"
                            onClick={() => removeField(sIdx, fIdx)}
                            aria-label="Remove field"
                            className="rounded border border-red-500/40 p-1 text-red-300 hover:bg-red-950"
                          >
                            <Trash2 className="h-3 w-3" />
                          </button>
                        </div>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
              )}
            </div>

            <button
              type="submit"
              className="rounded-lg bg-amber-500 px-3.5 py-1.5 font-semibold text-slate-950 hover:bg-amber-400"
            >
              Publish new playbook version
            </button>
          </form>
        </div>

        {/* Visual Framework Editor */}
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-200">
              <Layers className="h-4 w-4 text-amber-400" aria-hidden="true" />
              <span>Best-Practice Frameworks</span>
            </div>
            <div className="flex items-center gap-2">
              <select
                aria-label="Load framework to edit"
                value={fwCode}
                onChange={(e) => {
                  const found = frameworksList.find((f) => f.code === e.target.value);
                  if (found) selectFramework(found);
                }}
                className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-slate-100"
              >
                {frameworksList.map((f) => (
                  <option key={f.id} value={f.code}>
                    {f.name} {f.isDefault ? "(Default)" : ""}
                  </option>
                ))}
              </select>
              <button
                type="button"
                onClick={() => {
                  setFwCode(`custom_${Date.now().toString(36)}`);
                  setFwName("New Custom Framework");
                  setFwDesc("Organisation-defined incident lifecycle.");
                  setFwPhases([
                    { key: "prepare", label: "Prepare", canonicalPhase: "preparation", order: 1 },
                    { key: "detect", label: "Detect", canonicalPhase: "detection", order: 2 },
                    { key: "contain", label: "Contain", canonicalPhase: "containment", order: 3 },
                  ]);
                  setFwDefault(false);
                }}
                className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-800 px-2 py-1 text-slate-200 hover:bg-slate-700"
              >
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                <span>New</span>
              </button>
            </div>
          </div>

          <form onSubmit={handleSaveFramework} className="space-y-3">
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="mb-1 block text-slate-400">Code (lowercase, underscores)</label>
                <input
                  required
                  value={fwCode}
                  onChange={(e) => setFwCode(e.target.value)}
                  className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
                />
              </div>
              <div>
                <label className="mb-1 block text-slate-400">Framework name</label>
                <input
                  required
                  value={fwName}
                  onChange={(e) => setFwName(e.target.value)}
                  className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
                />
              </div>
            </div>
            <div>
              <label className="mb-1 block text-slate-400">Description</label>
              <input
                required
                value={fwDesc}
                onChange={(e) => setFwDesc(e.target.value)}
                className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
              />
            </div>

            <div className="space-y-2 border-t border-slate-800 pt-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-slate-200">
                  Phases &amp; Canonical Mapping ({fwPhases.length})
                </span>
                <div className="flex items-center gap-1.5">
                  <div className="inline-flex rounded border border-slate-700 bg-slate-950 p-0.5">
                    <button
                      type="button"
                      onClick={() => toggleFwMode("visual")}
                      className={`rounded px-2 py-0.5 text-[11px] font-medium ${
                        fwMode === "visual"
                          ? "bg-amber-500 text-slate-950"
                          : "text-slate-300 hover:text-slate-100"
                      }`}
                    >
                      Plain English
                    </button>
                    <button
                      type="button"
                      onClick={() => toggleFwMode("json")}
                      className={`rounded px-2 py-0.5 text-[11px] font-medium ${
                        fwMode === "json"
                          ? "bg-amber-500 text-slate-950"
                          : "text-slate-300 hover:text-slate-100"
                      }`}
                    >
                      JSON
                    </button>
                  </div>
                  {fwMode === "visual" && (
                    <button
                      type="button"
                      onClick={addFrameworkPhase}
                      className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-800 px-2 py-1 text-slate-200 hover:bg-slate-700"
                    >
                      <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>Add phase</span>
                    </button>
                  )}
                </div>
              </div>

              {fwMode === "json" ? (
                <textarea
                  rows={10}
                  value={fwJsonText}
                  onChange={(e) => setFwJsonText(e.target.value)}
                  className="w-full rounded border border-slate-700 bg-slate-950 p-2 font-mono text-[11px] text-slate-100"
                />
              ) : (
              <div className="max-h-96 space-y-2 overflow-y-auto pr-1">
                {fwPhases.map((phase, pIdx) => (
                  <div
                    key={pIdx}
                    className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-800 bg-slate-950 p-2"
                  >
                    <span className="w-5 font-mono text-[11px] text-amber-300">
                      {pIdx + 1}.
                    </span>
                    <input
                      required
                      placeholder="Phase label"
                      value={phase.label}
                      onChange={(e) =>
                        setFwPhases((prev) =>
                          prev.map((x, i) =>
                            i === pIdx
                              ? {
                                  ...x,
                                  label: e.target.value,
                                  key:
                                    x.key ||
                                    e.target.value.toLowerCase().replace(/[^a-z0-9]+/g, "_"),
                                }
                              : x
                          )
                        )
                      }
                      className="flex-1 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-100"
                    />
                    <select
                      value={phase.canonicalPhase}
                      onChange={(e) =>
                        setFwPhases((prev) =>
                          prev.map((x, i) =>
                            i === pIdx
                              ? { ...x, canonicalPhase: e.target.value as CanonicalPhase }
                              : x
                          )
                        )
                      }
                      className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-100"
                    >
                      {CANONICAL_PHASES.map((cp) => (
                        <option key={cp.value} value={cp.value}>
                          Maps to: {cp.label}
                        </option>
                      ))}
                    </select>
                    <button
                      type="button"
                      onClick={() => moveFrameworkPhase(pIdx, -1)}
                      aria-label="Move phase up"
                      className="rounded border border-slate-700 p-1 text-slate-300 hover:bg-slate-800"
                    >
                      <ArrowUp className="h-3 w-3" />
                    </button>
                    <button
                      type="button"
                      onClick={() => moveFrameworkPhase(pIdx, 1)}
                      aria-label="Move phase down"
                      className="rounded border border-slate-700 p-1 text-slate-300 hover:bg-slate-800"
                    >
                      <ArrowDown className="h-3 w-3" />
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        setFwPhases((prev) =>
                          prev
                            .filter((_, i) => i !== pIdx)
                            .map((p, i) => ({ ...p, order: i + 1 }))
                        )
                      }
                      aria-label="Remove phase"
                      className="rounded border border-red-500/40 p-1 text-red-300 hover:bg-red-950"
                    >
                      <Trash2 className="h-3 w-3" />
                    </button>
                  </div>
                ))}
              </div>
              )}
            </div>

            <label className="flex items-center gap-2 text-slate-300">
              <input
                type="checkbox"
                checked={fwDefault}
                onChange={(e) => setFwDefault(e.target.checked)}
              />
              <span>Set as organisation default framework</span>
            </label>
            <button
              type="submit"
              className="rounded-lg bg-amber-500 px-3.5 py-1.5 font-semibold text-slate-950 hover:bg-amber-400"
            >
              Save framework
            </button>
          </form>
        </div>
      </div>
    </section>
  );
}
