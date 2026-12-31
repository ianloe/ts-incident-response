"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Bell, Plus, Trash2 } from "lucide-react";

interface ChannelRow {
  id: string;
  name: string;
  kind: "slack" | "teams" | "email_relay" | "webhook";
  endpointUrl: string;
  hasSecret: boolean;
  allowPrivateNetwork: boolean;
  isEnabled: boolean;
}

export function NotificationChannelsAdminPanel() {
  const [channels, setChannels] = useState<ChannelRow[]>([]);
  const [name, setName] = useState("");
  const [kind, setKind] = useState<ChannelRow["kind"]>("webhook");
  const [endpointUrl, setEndpointUrl] = useState("");
  const [secret, setSecret] = useState("");
  const [allowPrivateNetwork, setAllowPrivateNetwork] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState<string | null>(null);

  const load = useCallback(async () => {
    const res = await fetch("/api/admin/notifications", { cache: "no-store" });
    if (!res.ok) return;
    const data = await res.json();
    setChannels(data.channels ?? []);
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setStatus(null);
    const res = await fetch("/api/admin/notifications", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name,
        kind,
        endpointUrl,
        secret: secret || undefined,
        allowPrivateNetwork,
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      setError(data.error ?? "Failed to create notification channel.");
      return;
    }
    setName("");
    setEndpointUrl("");
    setSecret("");
    setAllowPrivateNetwork(false);
    setStatus("Notification channel added.");
    await load();
  }

  async function handleToggle(ch: ChannelRow) {
    setError(null);
    const res = await fetch("/api/admin/notifications", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id: ch.id, isEnabled: !ch.isEnabled }),
    });
    if (!res.ok) {
      const d = await res.json().catch(() => ({}));
      setError(d.error ?? "Failed to update channel.");
      return;
    }
    await load();
  }

  async function handleDelete(id: string) {
    setError(null);
    const res = await fetch(`/api/admin/notifications?id=${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
    if (!res.ok) {
      setError("Failed to delete channel.");
      return;
    }
    await load();
  }

  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
      <div className="mb-3 flex items-center gap-2">
        <Bell className="h-4 w-4 text-amber-400" aria-hidden="true" />
        <h2 className="text-sm font-semibold text-slate-100">
          Outbound Notification Channels
        </h2>
      </div>
      {error && (
        <div role="alert" className="mb-3 rounded border border-red-500/50 bg-red-950/60 p-2 text-xs text-red-200">
          {error}
        </div>
      )}
      {status && (
        <div className="mb-3 rounded border border-emerald-500/50 bg-emerald-950/60 p-2 text-xs text-emerald-200">
          {status}
        </div>
      )}
      <form onSubmit={handleCreate} className="mb-4 grid gap-2 text-xs md:grid-cols-5">
        <input
          type="text"
          required
          placeholder="Channel name"
          value={name}
          onChange={(e) => setName(e.target.value)}
          className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
        />
        <select
          value={kind}
          onChange={(e) => setKind(e.target.value as ChannelRow["kind"])}
          className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
        >
          <option value="webhook">Webhook</option>
          <option value="slack">Slack</option>
          <option value="teams">Microsoft Teams</option>
          <option value="email_relay">Email Relay</option>
        </select>
        <input
          type="url"
          required
          placeholder="https://hooks.example.com/..."
          value={endpointUrl}
          onChange={(e) => setEndpointUrl(e.target.value)}
          className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100 md:col-span-2"
        />
        <input
          type="password"
          placeholder="HMAC secret (optional)"
          value={secret}
          onChange={(e) => setSecret(e.target.value)}
          className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
        />
        <label className="flex items-center gap-2 text-slate-300 md:col-span-3">
          <input
            type="checkbox"
            checked={allowPrivateNetwork}
            onChange={(e) => setAllowPrivateNetwork(e.target.checked)}
          />
          <span>Allow allowlisted private network host</span>
        </label>
        <button
          type="submit"
          className="inline-flex items-center justify-center gap-1 rounded bg-amber-500 px-3 py-1.5 font-semibold text-slate-950 hover:bg-amber-400 md:col-span-2"
        >
          <Plus className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Add channel</span>
        </button>
      </form>

      <div className="space-y-2 text-xs">
        {channels.length === 0 ? (
          <p className="text-slate-500">No notification channels configured.</p>
        ) : (
          channels.map((ch) => (
            <div
              key={ch.id}
              className="flex flex-wrap items-center justify-between gap-2 rounded border border-slate-800 bg-slate-950/70 px-3 py-2"
            >
              <div>
                <span className="font-semibold text-slate-200">{ch.name}</span>
                <span className="ml-2 rounded bg-slate-800 px-1.5 py-0.5 text-[10px] uppercase text-slate-300">
                  {ch.kind}
                </span>
                <p className="font-mono text-[11px] text-slate-400">{ch.endpointUrl}</p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => handleToggle(ch)}
                  className={`rounded px-2 py-1 text-[11px] font-medium ${
                    ch.isEnabled
                      ? "bg-emerald-900/60 text-emerald-200"
                      : "bg-slate-800 text-slate-400"
                  }`}
                >
                  {ch.isEnabled ? "Enabled" : "Disabled"}
                </button>
                <button
                  type="button"
                  onClick={() => handleDelete(ch.id)}
                  className="rounded border border-red-800/60 p-1 text-red-300 hover:bg-red-950/60"
                  aria-label={`Delete ${ch.name}`}
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          ))
        )}
      </div>
    </section>
  );
}
