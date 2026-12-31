"use client";

import React, { useCallback, useEffect, useState } from "react";
import { AuthGate } from "@/components/AuthGate";
import { IncidentWorkspace } from "@/components/IncidentWorkspace";
import {
  bindOfflineStoreToUser,
  wipeOfflineCachesOnly,
  wipeOfflineStore,
} from "@/lib/offline-store";

interface MeResponse {
  authenticated: boolean;
  user?: {
    id: string;
    email: string;
    displayName: string;
    orgRole: string;
    timezone: string;
    totpEnabled: boolean;
    mustChangePassword?: boolean;
    mustEnrollMfa?: boolean;
    mfaVerified: boolean;
  };
}

export default function HomePage() {
  const [state, setState] = useState<"loading" | "unauthenticated" | "authenticated">("loading");
  const [user, setUser] = useState<MeResponse["user"] | null>(null);

  const checkSession = useCallback(async () => {
    try {
      const res = await fetch("/api/auth/me", { cache: "no-store" });
      if (!res.ok) {
        if (res.status === 401) {
          const errData = await res.json().catch(() => ({}));
          if (errData?.revoked) {
            await wipeOfflineStore();
          } else {
            await wipeOfflineCachesOnly();
          }
        }
        setUser(null);
        setState("unauthenticated");
        return;
      }
      const data: MeResponse = await res.json();
      if (data.authenticated && data.user) {
        await bindOfflineStoreToUser(data.user.id);
        setUser(data.user);
        setState("authenticated");
      } else {
        setUser(null);
        setState("unauthenticated");
      }
    } catch {
      setUser(null);
      setState("unauthenticated");
    }
  }, []);

  useEffect(() => {
    checkSession();
  }, [checkSession]);

  if (state === "loading") {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-950 text-sm text-slate-400">
        Initialising IR Command...
      </div>
    );
  }

  if (state === "unauthenticated" || !user) {
    return <AuthGate onAuthenticated={checkSession} />;
  }

  if (user.mustChangePassword) {
    return <ForcePasswordChange onChanged={checkSession} />;
  }

  if (user.mustEnrollMfa) {
    return <ForceMfaEnrolment onEnrolled={checkSession} />;
  }

  return (
    <IncidentWorkspace
      user={user}
      onSignedOut={() => {
        setUser(null);
        setState("unauthenticated");
      }}
      onRefreshUser={checkSession}
    />
  );
}

function ForcePasswordChange({ onChanged }: { onChanged: () => void }) {
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [err, setErr] = useState<string | null>(null);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setErr(null);
    const res = await fetch("/api/auth/change-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ currentPassword, newPassword }),
    });
    const d = await res.json();
    if (!res.ok) {
      setErr(d.error ?? "Failed to update password.");
      return;
    }
    onChanged();
  }

  return (
    <main className="mx-auto flex min-h-screen max-w-md flex-col justify-center px-4">
      <form
        onSubmit={handleSubmit}
        className="space-y-4 rounded-xl border border-amber-500/50 bg-slate-900 p-6 text-sm"
      >
        <h1 className="text-lg font-bold text-slate-100">Password Change Required</h1>
        <p className="text-xs text-slate-400">
          Your account requires a new password (minimum 14 characters) before continuing.
        </p>
        {err && (
          <div role="alert" className="rounded border border-red-500/50 bg-red-950/60 p-2 text-xs text-red-200">
            {err}
          </div>
        )}
        <input
          type="password"
          required
          placeholder="Current password"
          value={currentPassword}
          onChange={(e) => setCurrentPassword(e.target.value)}
          className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
        />
        <input
          type="password"
          required
          minLength={14}
          placeholder="New password (min 14 chars)"
          value={newPassword}
          onChange={(e) => setNewPassword(e.target.value)}
          className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
        />
        <button
          type="submit"
          className="w-full rounded-lg bg-amber-500 px-4 py-2 font-semibold text-slate-950"
        >
          Update password
        </button>
      </form>
    </main>
  );
}

function ForceMfaEnrolment({ onEnrolled }: { onEnrolled: () => void }) {
  const [qrCodeUrl, setQrCodeUrl] = useState<string | null>(null);
  const [secret, setSecret] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [err, setErr] = useState<string | null>(null);

  async function startSetup() {
    setErr(null);
    const res = await fetch("/api/auth/totp/setup", { method: "POST" });
    const d = await res.json();
    if (!res.ok) {
      setErr(d.error ?? "Failed to start TOTP enrolment.");
      return;
    }
    setQrCodeUrl(d.qrDataUrl ?? d.qrCodeDataUrl ?? null);
    setSecret(d.secret ?? d.manualKey ?? null);
  }

  async function verifyCode(e: React.FormEvent) {
    e.preventDefault();
    setErr(null);
    const res = await fetch("/api/auth/totp/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code }),
    });
    const d = await res.json();
    if (!res.ok) {
      setErr(d.error ?? "Failed to verify TOTP code.");
      return;
    }
    const rcRes = await fetch("/api/auth/recovery-codes", { method: "POST" });
    if (rcRes.ok) {
      const rcData = await rcRes.json();
      setRecoveryCodes(rcData.codes ?? null);
      return;
    }
    onEnrolled();
  }

  async function handleSignOut() {
    await fetch("/api/auth/logout", { method: "POST" });
    onEnrolled();
  }

  return (
    <main className="mx-auto flex min-h-screen max-w-md flex-col justify-center px-4">
      <div className="space-y-4 rounded-xl border border-amber-500/50 bg-slate-900 p-6 text-sm">
        <div className="flex items-center justify-between gap-2">
          <h1 className="text-lg font-bold text-slate-100">Multi-Factor Enrolment Required</h1>
          <button
            type="button"
            onClick={handleSignOut}
            className="text-xs text-slate-400 underline hover:text-slate-200"
          >
            Sign out
          </button>
        </div>
        <p className="text-xs text-slate-400">
          Multi-factor authentication is mandatory. Enrol an authenticator app before accessing incidents.
        </p>
        {err && (
          <div role="alert" className="rounded border border-red-500/50 bg-red-950/60 p-2 text-xs text-red-200">
            {err}
          </div>
        )}
        {recoveryCodes ? (
          <div className="space-y-3">
            <p className="text-xs text-amber-200">
              Save these one-time recovery codes in a secure password manager. They will not be shown again.
            </p>
            <div className="grid grid-cols-2 gap-2 rounded bg-slate-950 p-3 font-mono text-xs text-slate-200">
              {recoveryCodes.map((c) => (
                <div key={c}>{c}</div>
              ))}
            </div>
            <button
              type="button"
              onClick={onEnrolled}
              className="w-full rounded-lg bg-amber-500 px-4 py-2 font-semibold text-slate-950"
            >
              Continue to workspace
            </button>
          </div>
        ) : !secret ? (
          <button
            type="button"
            onClick={startSetup}
            className="w-full rounded-lg bg-amber-500 px-4 py-2 font-semibold text-slate-950"
          >
            Set up authenticator app
          </button>
        ) : (
          <form onSubmit={verifyCode} className="space-y-3">
            {qrCodeUrl && (
              <img src={qrCodeUrl} alt="TOTP QR code" className="mx-auto h-40 w-40 rounded bg-white p-2" />
            )}
            <p className="break-all rounded bg-slate-950 p-2 font-mono text-xs text-slate-300">{secret}</p>
            <input
              type="text"
              required
              placeholder="6-digit authenticator code"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
            />
            <button
              type="submit"
              className="w-full rounded-lg bg-amber-500 px-4 py-2 font-semibold text-slate-950"
            >
              Verify and activate MFA
            </button>
          </form>
        )}
      </div>
    </main>
  );
}
