"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Bot, CheckCircle2, PlugZap, ShieldAlert, Trash2 } from "lucide-react";

interface Preset {
  preset: string;
  name: string;
  defaultBaseUrl: string;
  apiStyle: "openai" | "anthropic";
}

interface ProviderRow {
  id: string;
  preset: string;
  name: string;
  baseUrl: string;
  apiStyle: string;
  hasApiKey: boolean;
  defaultModel: string;
  fallbackModel: string;
  allowPrivateNetwork: boolean;
  timeoutMs: number;
  dailyTokenLimit: number;
  isDefault: boolean;
}

export function LlmAdminPanel() {
  const [presets, setPresets] = useState<Preset[]>([]);
  const [providers, setProviders] = useState<ProviderRow[]>([]);
  const [preset, setPreset] = useState("openrouter");
  const [name, setName] = useState("OpenRouter");
  const [baseUrl, setBaseUrl] = useState("https://openrouter.ai/api/v1");
  const [apiStyle, setApiStyle] = useState<"openai" | "anthropic">("openai");
  const [apiKey, setApiKey] = useState("");
  const [defaultModel, setDefaultModel] = useState("");
  const [fallbackModel, setFallbackModel] = useState("");
  const [allowPrivate, setAllowPrivate] = useState(false);
  const [isDefault, setIsDefault] = useState(true);
  const [fetchedModels, setFetchedModels] = useState<string[]>([]);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const load = useCallback(async () => {
    const res = await fetch("/api/admin/llm");
    if (!res.ok) return;
    const d = await res.json();
    setPresets(d.presets ?? []);
    setProviders(d.providers ?? []);
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  function handlePresetChange(code: string) {
    setPreset(code);
    const p = presets.find((x) => x.preset === code);
    if (p) {
      setName(p.name);
      setBaseUrl(p.defaultBaseUrl);
      setApiStyle(p.apiStyle);
    }
  }

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    setErr(null);
    setMsg(null);
    const res = await fetch("/api/admin/llm", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        preset,
        name,
        baseUrl,
        apiStyle,
        apiKey: apiKey || undefined,
        defaultModel,
        fallbackModel,
        allowPrivateNetwork: allowPrivate,
        isDefault,
      }),
    });
    const d = await res.json();
    if (!res.ok) {
      setErr(d.error ?? "Failed to save provider.");
      return;
    }
    setApiKey("");
    setMsg(`Saved provider ${d.provider.name} (API key encrypted at rest, write-only).`);
    await load();
  }

  const [testingId, setTestingId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);

  async function handleDelete(provider: ProviderRow) {
    if (!window.confirm(`Remove provider "${provider.name}"?`)) {
      return;
    }
    setErr(null);
    setMsg(null);
    setDeletingId(provider.id);
    try {
      const res = await fetch("/api/admin/llm", {
        method: "DELETE",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ providerId: provider.id }),
      });
      const text = await res.text();
      let d: { error?: string } = {};
      try {
        d = JSON.parse(text);
      } catch {
        setErr(`Failed to remove provider (HTTP ${res.status}).`);
        return;
      }
      if (!res.ok) {
        setErr(d.error ?? "Failed to remove provider.");
        return;
      }
      setMsg(`Removed provider ${provider.name}.`);
      await load();
    } catch (error) {
      setErr(error instanceof Error ? error.message : "Failed to remove provider.");
    } finally {
      setDeletingId(null);
    }
  }

  async function handleTest(providerId: string) {
    setErr(null);
    setMsg(null);
    setTestingId(providerId);
    try {
      const res = await fetch("/api/admin/llm/test", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ providerId }),
      });
      const text = await res.text();
      let d: { error?: string; models?: string[]; modelCount?: number } = {};
      try {
        d = JSON.parse(text);
      } catch {
        setErr(`Connection test failed (HTTP ${res.status}).`);
        return;
      }
      if (!res.ok) {
        setErr(d.error ?? "Connection test failed.");
        return;
      }
      setFetchedModels(d.models ?? []);
      setMsg(`Connection succeeded: ${d.modelCount ?? 0} models discovered. Select one in the Default model field above.`);
    } catch (error) {
      setErr(error instanceof Error ? error.message : "Connection test failed.");
    } finally {
      setTestingId(null);
    }
  }

  return (
    <section
      aria-label="LLM Administration Panel"
      className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 text-xs"
    >
      <div className="mb-3 flex items-center gap-2 text-sm font-semibold text-slate-200">
        <Bot className="h-4 w-4 text-amber-400" aria-hidden="true" />
        <span>LLM Administration (Advisory AI)</span>
      </div>

      {err && (
        <div role="alert" className="mb-3 flex items-center gap-2 rounded border border-red-500/50 bg-red-950/60 p-2 text-red-200">
          <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{err}</span>
        </div>
      )}
      {msg && (
        <div role="status" className="mb-3 flex items-center gap-2 rounded border border-emerald-500/50 bg-emerald-950/60 p-2 text-emerald-200">
          <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{msg}</span>
        </div>
      )}

      <form onSubmit={handleSave} className="grid gap-3 md:grid-cols-3">
        <div>
          <label className="mb-1 block text-slate-300">Provider preset</label>
          <select
            value={preset}
            onChange={(e) => handlePresetChange(e.target.value)}
            className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
          >
            {presets.map((p) => (
              <option key={p.preset} value={p.preset}>
                {p.name}
              </option>
            ))}
          </select>
        </div>

        <div>
          <label className="mb-1 block text-slate-300">Base URL</label>
          <input
            required
            type="url"
            value={baseUrl}
            onChange={(e) => setBaseUrl(e.target.value)}
            className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
          />
        </div>

        <div>
          <label className="mb-1 block text-slate-300">API key (write-only, encrypted)</label>
          <input
            type="password"
            placeholder="Leave blank to keep existing key"
            value={apiKey}
            onChange={(e) => setApiKey(e.target.value)}
            className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
          />
        </div>

        <div>
          <label className="mb-1 block text-slate-300">Default model</label>
          <input
            placeholder="Enter or select fetched model"
            list="fetched-llm-models"
            value={defaultModel}
            onChange={(e) => setDefaultModel(e.target.value)}
            className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
          />
          <datalist id="fetched-llm-models">
            {fetchedModels.map((m) => (
              <option key={m} value={m} />
            ))}
          </datalist>
        </div>

        <div>
          <label className="mb-1 block text-slate-300">Fallback model</label>
          <input
            placeholder="Optional fallback model"
            value={fallbackModel}
            onChange={(e) => setFallbackModel(e.target.value)}
            className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
          />
        </div>

        <div className="flex flex-col justify-end gap-2">
          <label className="flex items-center gap-2 text-slate-300">
            <input
              type="checkbox"
              checked={allowPrivate}
              onChange={(e) => setAllowPrivate(e.target.checked)}
            />
            <span>Allow private network (Ollama/vLLM SSRF override)</span>
          </label>
          <label className="flex items-center gap-2 text-slate-300">
            <input
              type="checkbox"
              checked={isDefault}
              onChange={(e) => setIsDefault(e.target.checked)}
            />
            <span>Set as default provider</span>
          </label>
        </div>

        <div className="md:col-span-3">
          <button
            type="submit"
            className="rounded-lg bg-amber-500 px-3.5 py-1.5 font-semibold text-slate-950 hover:bg-amber-400"
          >
            Save provider
          </button>
        </div>
      </form>

      {providers.length > 0 && (
        <div className="mt-4 space-y-2 border-t border-slate-800 pt-3">
          {providers.map((p) => (
            <div
              key={p.id}
              className="flex flex-wrap items-center justify-between gap-2 rounded border border-slate-800 bg-slate-950 p-2.5"
            >
              <div>
                <span className="font-semibold text-slate-100">{p.name}</span>{" "}
                <span className="text-slate-400">({p.baseUrl})</span>{" "}
                {p.isDefault && (
                  <span className="rounded bg-amber-500/20 px-1.5 py-0.5 text-[10px] text-amber-300">
                    DEFAULT
                  </span>
                )}
                <p className="text-[11px] text-slate-500">
                  Key: {p.hasApiKey ? "Stored (encrypted)" : "None"} | Model: {p.defaultModel || "Unset"}
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={testingId === p.id || deletingId === p.id}
                  onClick={() => handleTest(p.id)}
                  className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-slate-200 hover:bg-slate-800 disabled:opacity-50"
                >
                  <PlugZap className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
                  <span>{testingId === p.id ? "Testing..." : "Test & fetch models"}</span>
                </button>
                <button
                  type="button"
                  disabled={deletingId === p.id || testingId === p.id}
                  onClick={() => handleDelete(p)}
                  className="inline-flex items-center gap-1 rounded border border-red-500/40 bg-red-950/50 px-2.5 py-1 text-red-200 hover:bg-red-900/60 disabled:opacity-50"
                >
                  <Trash2 className="h-3.5 w-3.5 text-red-400" aria-hidden="true" />
                  <span>{deletingId === p.id ? "Removing..." : "Remove"}</span>
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
