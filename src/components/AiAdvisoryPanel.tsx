"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Bot, CheckCircle2, Eye, Send, ShieldAlert } from "lucide-react";

interface AiInteraction {
  id: string;
  featureKey: string;
  model: string;
  promptSha256: string;
  citedRecordIds: string[];
  responseText: string;
  tokensIn: number;
  tokensOut: number;
  acceptedByUser: boolean;
  createdAt: string;
}

export function AiAdvisoryPanel({ incidentId }: { incidentId: string }) {
  const [aiEnabled, setAiEnabled] = useState(true);
  const [interactions, setInteractions] = useState<AiInteraction[]>([]);
  const [featureKey, setFeatureKey] = useState("next_steps");
  const [prompt, setPrompt] = useState("");
  const [redactSensitive, setRedactSensitive] = useState(true);
  const [preview, setPreview] = useState<{
    prompt: string;
    untrustedContext: string;
    citedRecordIds: string[];
    previewHash: string;
  } | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const load = useCallback(async () => {
    const res = await fetch(`/api/incidents/${incidentId}/ai`);
    if (!res.ok) return;
    const d = await res.json();
    setAiEnabled(Boolean(d.aiEnabled));
    setInteractions(d.interactions ?? []);
  }, [incidentId]);

  useEffect(() => {
    load();
  }, [load]);

  async function handlePreview(e: React.FormEvent) {
    e.preventDefault();
    setErr(null);
    const res = await fetch(`/api/incidents/${incidentId}/ai`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mode: "preview", featureKey, prompt, redactSensitive }),
    });
    const d = await res.json();
    if (!res.ok) {
      setErr(d.error ?? "Preview failed.");
      return;
    }
    setPreview(d.preview);
  }

  async function handleSend() {
    setErr(null);
    setLoading(true);
    try {
      const res = await fetch(`/api/incidents/${incidentId}/ai`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mode: "execute",
          featureKey,
          prompt,
          redactSensitive,
          previewHash: preview?.previewHash,
        }),
      });
      const d = await res.json();
      if (!res.ok) {
        setErr(d.error ?? "AI request failed.");
        return;
      }
      setPreview(null);
      setPrompt("");
      await load();
    } finally {
      setLoading(false);
    }
  }

  async function handleAccept(interactionId: string) {
    const res = await fetch(`/api/incidents/${incidentId}/ai`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ interactionId }),
    });
    if (res.ok) await load();
  }

  if (!aiEnabled) {
    return (
      <div className="rounded-lg border border-slate-800 bg-slate-950 p-3 text-xs text-slate-400">
        External AI assistance is switched off for this incident (restricted incidents default to off).
      </div>
    );
  }

  return (
    <div className="space-y-3 text-xs">
      <div className="rounded border border-amber-500/40 bg-amber-950/30 p-2 text-amber-200">
        <strong>AI advises. People decide.</strong> All outputs are plain text only, cite source records, and require human acceptance.
      </div>

      {err && (
        <div role="alert" className="flex items-center gap-2 rounded border border-red-500/50 bg-red-950/60 p-2 text-red-200">
          <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{err}</span>
        </div>
      )}

      <form onSubmit={handlePreview} className="space-y-2">
        <div className="flex flex-wrap gap-2">
          <select
            value={featureKey}
            onChange={(e) => setFeatureKey(e.target.value)}
            className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
          >
            <option value="next_steps">Suggest next steps</option>
            <option value="summary">Shift handover / Exec summary</option>
            <option value="notification_draft">Draft notification</option>
            <option value="ioc_mitre">Extract IOCs &amp; MITRE ATT&amp;CK</option>
            <option value="gap_analysis">Timeline &amp; evidence gaps</option>
            <option value="chat">Incident-scoped Q&amp;A</option>
          </select>
          <input
            required
            placeholder="Ask AI advisory assistant..."
            value={prompt}
            onChange={(e) => setPrompt(e.target.value)}
            className="flex-1 rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
          />
          <button
            type="submit"
            className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-3 py-1.5 text-slate-200 hover:bg-slate-800"
          >
            <Eye className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Preview payload</span>
          </button>
        </div>
        <label className="flex items-center gap-2 text-slate-300">
          <input
            type="checkbox"
            checked={redactSensitive}
            onChange={(e) => setRedactSensitive(e.target.checked)}
          />
          <span>Redact secrets and personal data before sending (recommended)</span>
        </label>
      </form>

      {preview && (
        <div className="space-y-2 rounded-lg border border-amber-500/50 bg-slate-950 p-3">
          <p className="font-semibold text-amber-300">Exact Payload Preview (Not Sent Yet)</p>
          <pre className="max-h-40 overflow-auto whitespace-pre-wrap rounded bg-slate-900 p-2 font-mono text-[11px] text-slate-300">
            {preview.prompt}
            {"\n\n"}
            {preview.untrustedContext}
          </pre>
          <button
            type="button"
            disabled={loading}
            onClick={handleSend}
            className="inline-flex items-center gap-1.5 rounded bg-amber-500 px-3 py-1.5 font-semibold text-slate-950 hover:bg-amber-400 disabled:opacity-50"
          >
            <Send className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{loading ? "Sending..." : "Confirm & send"}</span>
          </button>
        </div>
      )}

      <div className="space-y-2">
        {interactions.map((item) => (
          <div key={item.id} className="rounded-lg border border-slate-800 bg-slate-950 p-3 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 font-semibold text-amber-300">
                <Bot className="h-3.5 w-3.5" aria-hidden="true" />
                <span>AI ADVISORY ({item.model})</span>
              </span>
              {item.acceptedByUser ? (
                <span className="inline-flex items-center gap-1 text-emerald-300">
                  <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Accepted by human</span>
                </span>
              ) : (
                <button
                  type="button"
                  onClick={() => handleAccept(item.id)}
                  className="rounded border border-emerald-500/60 bg-emerald-950/60 px-2.5 py-1 text-emerald-200 hover:bg-emerald-900"
                >
                  Accept into record
                </button>
              )}
            </div>
            {/* Rendered strictly as plain text, never raw HTML */}
            <p className="whitespace-pre-wrap text-slate-200">{item.responseText}</p>
            <p className="font-mono text-[10px] text-slate-500">
              Cited records: {item.citedRecordIds.length} | Prompt SHA-256: {item.promptSha256.slice(0, 16)}... | Tokens: {item.tokensIn}/{item.tokensOut}
            </p>
          </div>
        ))}
      </div>
    </div>
  );
}
