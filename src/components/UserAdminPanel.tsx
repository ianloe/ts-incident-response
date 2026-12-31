"use client";

import React, { useCallback, useEffect, useState } from "react";
import { ShieldAlert, UserPlus, Users, CheckCircle2 } from "lucide-react";

interface UserRow {
  id: string;
  email: string;
  displayName: string;
  orgRole: string;
  timezone: string;
  totpEnabled: boolean;
  isActive: boolean;
}

const ORG_ROLES = [
  "administrator",
  "incident_commander",
  "responder",
  "evidence_custodian",
  "scribe",
  "legal_privacy",
  "communications",
  "executive",
  "external_party",
];

export function UserAdminPanel() {
  const [usersList, setUsersList] = useState<UserRow[]>([]);
  const [email, setEmail] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [password, setPassword] = useState("");
  const [orgRole, setOrgRole] = useState("responder");
  const [timezone, setTimezone] = useState("Asia/Singapore");
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const loadUsers = useCallback(async () => {
    const res = await fetch("/api/admin/users");
    if (!res.ok) return;
    const d = await res.json();
    setUsersList(d.users ?? []);
  }, []);

  useEffect(() => {
    loadUsers();
  }, [loadUsers]);

  async function handleCreateUser(e: React.FormEvent) {
    e.preventDefault();
    setErr(null);
    setMsg(null);
    const res = await fetch("/api/admin/users", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, displayName, password, orgRole, timezone }),
    });
    const d = await res.json();
    if (!res.ok) {
      setErr(d.error ?? "Failed to create user.");
      return;
    }
    setEmail("");
    setDisplayName("");
    setPassword("");
    setMsg(`Created user ${d.user.email} (${d.user.orgRole}).`);
    await loadUsers();
  }

  async function handleRevokeSessions(targetUserId: string) {
    setErr(null);
    setMsg(null);
    const res = await fetch("/api/auth/sessions/revoke", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ targetUserId, reason: "admin_revocation" }),
    });
    const d = await res.json();
    if (!res.ok) {
      setErr(d.error ?? "Failed to revoke sessions.");
      return;
    }
    setMsg(`Revoked ${d.revokedCount} active session(s).`);
  }

  return (
    <section
      aria-label="User Administration"
      className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 text-xs"
    >
      <div className="mb-3 flex items-center gap-2 text-sm font-semibold text-slate-200">
        <Users className="h-4 w-4 text-amber-400" aria-hidden="true" />
        <span>User Administration (Out-of-Band Accounts)</span>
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

      <form onSubmit={handleCreateUser} className="grid gap-3 md:grid-cols-5">
        <input
          type="email"
          required
          placeholder="Email address"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
        />
        <input
          required
          minLength={2}
          placeholder="Display name"
          value={displayName}
          onChange={(e) => setDisplayName(e.target.value)}
          className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
        />
        <input
          type="password"
          required
          minLength={14}
          placeholder="Password (min 14 chars)"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
        />
        <select
          value={orgRole}
          onChange={(e) => setOrgRole(e.target.value)}
          className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
        >
          {ORG_ROLES.map((r) => (
            <option key={r} value={r}>
              {r.replace("_", " ")}
            </option>
          ))}
        </select>
        <div className="flex gap-2">
          <input
            value={timezone}
            onChange={(e) => setTimezone(e.target.value)}
            aria-label="Timezone"
            className="w-28 rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-slate-100"
          />
          <button
            type="submit"
            className="inline-flex items-center gap-1 rounded-lg bg-amber-500 px-3 py-1.5 font-semibold text-slate-950 hover:bg-amber-400"
          >
            <UserPlus className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Add</span>
          </button>
        </div>
      </form>

      {usersList.length > 0 && (
        <div className="mt-4 space-y-1.5 border-t border-slate-800 pt-3">
          {usersList.map((u) => (
            <div
              key={u.id}
              className="flex flex-wrap items-center justify-between gap-2 rounded border border-slate-800 bg-slate-950 px-3 py-2"
            >
              <div>
                <span className="font-semibold text-slate-100">{u.displayName}</span>{" "}
                <span className="text-slate-400">({u.email})</span>{" "}
                <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300">
                  {u.orgRole}
                </span>
                <span className="ml-2 text-[11px] text-slate-500">
                  MFA: {u.totpEnabled ? "TOTP" : "Unset"} | {u.timezone}
                </span>
              </div>
              <div className="flex flex-wrap gap-1.5">
                <button
                  type="button"
                  onClick={async () => {
                    if (!window.confirm(`Reset MFA (TOTP, passkeys, and recovery codes) for ${u.email}?`)) {
                      return;
                    }
                    setErr(null);
                    setMsg(null);
                    const res = await fetch("/api/admin/users", {
                      method: "PATCH",
                      headers: { "Content-Type": "application/json" },
                      body: JSON.stringify({
                        action: "reset_mfa",
                        userId: u.id,
                      }),
                    });
                    const d = await res.json().catch(() => ({}));
                    if (!res.ok) setErr(d.error ?? "MFA reset failed.");
                    else {
                      setMsg(`MFA reset for ${u.email} (active sessions revoked).`);
                      await loadUsers();
                    }
                  }}
                  className="rounded border border-sky-500/50 bg-sky-950/30 px-2 py-1 text-[11px] text-sky-200 hover:bg-sky-950"
                >
                  Reset MFA
                </button>
                <button
                  type="button"
                  onClick={async () => {
                    const pw = window.prompt("Enter temporary password (min 14 characters):");
                    if (!pw) return;
                    const res = await fetch("/api/admin/users", {
                      method: "PATCH",
                      headers: { "Content-Type": "application/json" },
                      body: JSON.stringify({
                        action: "reset_password",
                        userId: u.id,
                        newPassword: pw,
                      }),
                    });
                    const d = await res.json();
                    if (!res.ok) setErr(d.error ?? "Reset failed.");
                    else setMsg(`Password reset for ${u.email} (must change on next sign-in).`);
                  }}
                  className="rounded border border-amber-500/50 bg-amber-950/30 px-2 py-1 text-[11px] text-amber-200"
                >
                  Reset password
                </button>
                <button
                  type="button"
                  onClick={async () => {
                    const res = await fetch("/api/admin/users", {
                      method: "PATCH",
                      headers: { "Content-Type": "application/json" },
                      body: JSON.stringify({
                        action: "set_active",
                        userId: u.id,
                        isActive: !u.isActive,
                      }),
                    });
                    const d = await res.json();
                    if (!res.ok) setErr(d.error ?? "Status update failed.");
                    else await loadUsers();
                  }}
                  className="rounded border border-slate-700 px-2 py-1 text-[11px] text-slate-200"
                >
                  {u.isActive ? "Disable" : "Enable"}
                </button>
                <button
                  type="button"
                  onClick={() => handleRevokeSessions(u.id)}
                  className="rounded border border-red-500/50 bg-red-950/40 px-2.5 py-1 text-[11px] text-red-200 hover:bg-red-950"
                >
                  Revoke sessions
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
