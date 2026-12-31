"use client";

import React, { useCallback, useEffect, useState } from "react";
import { BookOpen, CheckCircle2, Layers, ShieldAlert } from "lucide-react";

interface PlaybookRow {
  id: string;
  slug: string;
  version: number;
  title: string;
  incidentType: string;
  description: string;
  stepsJson: unknown[];
}

interface FrameworkRow {
  id: string;
  code: string;
  name: string;
  description: string;
  phasesJson: unknown[];
  isDefault: boolean;
}

export function PlaybookAndFrameworkAdminPanel() {
  const [playbooksList, setPlaybooksList] = useState<PlaybookRow[]>([]);
  const [frameworksList, setFrameworksList] = useState<FrameworkRow[]>([]);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  // Playbook editor state
  const [pbSlug, setPbSlug] = useState("");
  const [pbTitle, setPbTitle] = useState("");
  const [pbType, setPbType] = useState("");
  const [pbDesc, setPbDesc] = useState("");
  const [pbStepsText, setPbStepsText] = useState("[]");

  // Framework editor state
  const [fwCode, setFwCode] = useState("");
  const [fwName, setFwName] = useState("");
  const [fwDesc, setFwDesc] = useState("");
  const [fwPhasesText, setFwPhasesText] = useState("[]");
  const [fwDefault, setFwDefault] = useState(false);

  const loadAll = useCallback(async () => {
    const [pbRes, fwRes] = await Promise.all([
      fetch("/api/playbooks"),
      fetch("/api/frameworks"),
    ]);
    if (pbRes.ok) {
      const pbs: PlaybookRow[] = (await pbRes.json()).playbooks ?? [];
      setPlaybooksList(pbs);
      if (pbs[0] && !pbSlug) {
        selectPlaybook(pbs[0]);
      }
    }
    if (fwRes.ok) {
      const fws: FrameworkRow[] = (await fwRes.json()).frameworks ?? [];
      setFrameworksList(fws);
      if (fws[0] && !fwCode) {
        selectFramework(fws[0]);
      }
    }
  }, [pbSlug, fwCode]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  function selectPlaybook(pb: PlaybookRow) {
    setPbSlug(pb.slug);
    setPbTitle(pb.title);
    setPbType(pb.incidentType);
    setPbDesc(pb.description);
    setPbStepsText(JSON.stringify(pb.stepsJson, null, 2));
  }

  function selectFramework(fw: FrameworkRow) {
    setFwCode(fw.code);
    setFwName(fw.name);
    setFwDesc(fw.description);
    setFwPhasesText(JSON.stringify(fw.phasesJson, null, 2));
    setFwDefault(fw.isDefault);
  }

  async function handlePublishPlaybook(e: React.FormEvent) {
    e.preventDefault();
    setErr(null);
    setMsg(null);
    let stepsJson: unknown[];
    try {
      stepsJson = JSON.parse(pbStepsText);
    } catch {
      setErr("Playbook steps JSON is invalid.");
      return;
    }
    const res = await fetch("/api/playbooks", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        slug: pbSlug.trim(),
        title: pbTitle.trim(),
        incidentType: pbType.trim(),
        description: pbDesc.trim(),
        stepsJson,
      }),
    });
    const d = await res.json();
    if (!res.ok) {
      setErr(d.error ?? "Failed to publish playbook version.");
      return;
    }
    setMsg(`Published ${d.playbook.title} v${d.playbook.version} (existing incidents remain pinned to their starting version).`);
    await loadAll();
  }

  async function handleSaveFramework(e: React.FormEvent) {
    e.preventDefault();
    setErr(null);
    setMsg(null);
    let phasesJson: unknown[];
    try {
      phasesJson = JSON.parse(fwPhasesText);
    } catch {
      setErr("Framework phases JSON is invalid.");
      return;
    }
    const res = await fetch("/api/frameworks", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        code: fwCode.trim(),
        name: fwName.trim(),
        description: fwDesc.trim(),
        phasesJson,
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
        {/* Playbook Editor */}
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-200">
              <BookOpen className="h-4 w-4 text-amber-400" aria-hidden="true" />
              <span>Playbook Editor (Versioned)</span>
            </div>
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
          </div>

          <form onSubmit={handlePublishPlaybook} className="space-y-2.5">
            <div className="grid grid-cols-2 gap-2">
              <input
                required
                placeholder="Slug (e.g. ransomware)"
                value={pbSlug}
                onChange={(e) => setPbSlug(e.target.value)}
                className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
              />
              <input
                required
                placeholder="Incident type"
                value={pbType}
                onChange={(e) => setPbType(e.target.value)}
                className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
              />
            </div>
            <input
              required
              placeholder="Playbook title"
              value={pbTitle}
              onChange={(e) => setPbTitle(e.target.value)}
              className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
            />
            <input
              required
              placeholder="Description"
              value={pbDesc}
              onChange={(e) => setPbDesc(e.target.value)}
              className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
            />
            <label className="block text-slate-300">Steps definition (JSON)</label>
            <textarea
              rows={8}
              value={pbStepsText}
              onChange={(e) => setPbStepsText(e.target.value)}
              className="w-full rounded border border-slate-700 bg-slate-950 p-2 font-mono text-[11px] text-slate-100"
            />
            <button
              type="submit"
              className="rounded-lg bg-amber-500 px-3.5 py-1.5 font-semibold text-slate-950 hover:bg-amber-400"
            >
              Publish new playbook version
            </button>
          </form>
        </div>

        {/* Framework Editor */}
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-200">
              <Layers className="h-4 w-4 text-amber-400" aria-hidden="true" />
              <span>Best-Practice Frameworks</span>
            </div>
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
          </div>

          <form onSubmit={handleSaveFramework} className="space-y-2.5">
            <div className="grid grid-cols-2 gap-2">
              <input
                required
                placeholder="Code (e.g. nist_800_61_r3)"
                value={fwCode}
                onChange={(e) => setFwCode(e.target.value)}
                className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
              />
              <input
                required
                placeholder="Framework name"
                value={fwName}
                onChange={(e) => setFwName(e.target.value)}
                className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
              />
            </div>
            <input
              required
              placeholder="Description"
              value={fwDesc}
              onChange={(e) => setFwDesc(e.target.value)}
              className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
            />
            <label className="block text-slate-300">Phases &amp; canonical mapping (JSON)</label>
            <textarea
              rows={8}
              value={fwPhasesText}
              onChange={(e) => setFwPhasesText(e.target.value)}
              className="w-full rounded border border-slate-700 bg-slate-950 p-2 font-mono text-[11px] text-slate-100"
            />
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
