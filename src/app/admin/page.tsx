"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { startRegistration } from "@simplewebauthn/browser";
import {
  ArrowLeft,
  CheckCircle2,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldAlert,
} from "lucide-react";
import { UserAdminPanel } from "@/components/UserAdminPanel";
import { LlmAdminPanel } from "@/components/LlmAdminPanel";
import { PlaybookAndFrameworkAdminPanel } from "@/components/PlaybookAndFrameworkAdminPanel";
import { NotificationChannelsAdminPanel } from "@/components/NotificationChannelsAdminPanel";
import { ThemeToggle } from "@/components/ThemeToggle";

interface MeUser {
  id: string;
  email: string;
  displayName: string;
  orgRole: string;
  timezone: string;
  totpEnabled: boolean;
}

export default function AdminPage() {
  const [user, setUser] = useState<MeUser | null>(null);
  const [loading, setLoading] = useState(true);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [totpQr, setTotpQr] = useState<string | null>(null);
  const [totpSecret, setTotpSecret] = useState<string | null>(null);
  const [totpVerifyCode, setTotpVerifyCode] = useState("");
  const [auditStatus, setAuditStatus] = useState<{
    valid: boolean;
    totalEntries: number;
    reason: string | null;
  } | null>(null);
  const [exportKey, setExportKey] = useState<{
    publicKeyPem: string;
    fingerprintSha256: string;
  } | null>(null);

  const loadMe = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch("/api/auth/me", { cache: "no-store" });
      if (!res.ok) {
        setUser(null);
        return;
      }
      const d = await res.json();
      setUser(d.user ?? null);
      if (d.user?.orgRole === "administrator") {
        const keyRes = await fetch("/api/admin/export-key", { cache: "no-store" });
        if (keyRes.ok) {
          setExportKey(await keyRes.json());
        }
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadMe();
  }, [loadMe]);

  async function handleRegisterPasskey() {
    setError(null);
    setFeedback(null);
    try {
      const optRes = await fetch("/api/auth/webauthn/register-options", { method: "POST" });
      if (!optRes.ok) {
        setError("Could not start passkey registration.");
        return;
      }
      const options = await optRes.json();
      const attestation = await startRegistration({ optionsJSON: options });
      const verRes = await fetch("/api/auth/webauthn/register-verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ response: attestation, label: "Primary Passkey" }),
      });
      if (!verRes.ok) {
        const d = await verRes.json();
        setError(d.error ?? "Passkey registration failed.");
        return;
      }
      setFeedback("Passkey registered and logged to the audit chain.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Passkey registration cancelled.");
    }
  }

  async function handleStartTotp() {
    setError(null);
    const res = await fetch("/api/auth/totp/setup", { method: "POST" });
    if (!res.ok) {
      setError("Failed to generate TOTP secret.");
      return;
    }
    const data = await res.json();
    setTotpQr(data.qrDataUrl);
    setTotpSecret(data.secret);
  }

  async function handleVerifyTotp(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    const res = await fetch("/api/auth/totp/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: totpVerifyCode }),
    });
    const data = await res.json();
    if (!res.ok) {
      setError(data.error ?? "TOTP verification failed.");
      return;
    }
    setTotpQr(null);
    setTotpSecret(null);
    setTotpVerifyCode("");
    setFeedback("TOTP MFA enabled on your account.");
    await loadMe();
  }

  async function handleVerifyAuditChain() {
    setError(null);
    const res = await fetch("/api/audit/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ publishCheckpoint: true }),
    });
    const data = await res.json();
    if (!res.ok) {
      setError(data.error ?? "Audit verification failed.");
      return;
    }
    setAuditStatus(data.verification);
  }

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-950 text-sm text-slate-400">
        Loading administration console...
      </div>
    );
  }

  if (!user || user.orgRole !== "administrator") {
    return (
      <main className="mx-auto flex min-h-screen max-w-md flex-col justify-center px-4 text-center">
        <div className="rounded-xl border border-slate-800 bg-slate-900 p-6 space-y-4">
          <p className="text-sm text-slate-300">
            Administrator privileges are required to access this page.
          </p>
          <Link
            href="/"
            className="inline-flex items-center gap-1.5 rounded-lg bg-amber-500 px-4 py-2 text-xs font-semibold text-slate-950"
          >
            <ArrowLeft className="h-4 w-4" aria-hidden="true" />
            <span>Back to Incident Dashboard</span>
          </Link>
        </div>
      </main>
    );
  }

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
              <span className="text-base font-bold tracking-tight">IR Command | Admin</span>
              <span className="ml-2 rounded bg-slate-800 px-2 py-0.5 text-xs text-slate-300">
                {user.displayName}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <ThemeToggle />
            <Link
              href="/"
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
            >
              <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Incident Dashboard</span>
            </Link>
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

        <UserAdminPanel />
        <LlmAdminPanel />
        <NotificationChannelsAdminPanel />
        <PlaybookAndFrameworkAdminPanel />

        <section
          aria-label="Account security and audit integrity"
          className="grid gap-4 md:grid-cols-2"
        >
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
            <h2 className="mb-2 text-sm font-semibold text-slate-200">
              Out-of-Band Account Security
            </h2>
            <p className="mb-3 text-xs text-slate-400">
              MFA status:{" "}
              <strong className={user.totpEnabled ? "text-emerald-300" : "text-amber-300"}>
                {user.totpEnabled ? "TOTP enabled" : "TOTP not configured"}
              </strong>
            </p>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={handleRegisterPasskey}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-100 hover:bg-slate-700"
              >
                <KeyRound className="h-3.5 w-3.5 text-amber-400" aria-hidden="true" />
                <span>Register Passkey</span>
              </button>
              {!user.totpEnabled && (
                <button
                  type="button"
                  onClick={handleStartTotp}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/50 bg-amber-500/10 px-3 py-1.5 text-xs font-medium text-amber-200 hover:bg-amber-500/20"
                >
                  <Lock className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Set up TOTP MFA</span>
                </button>
              )}
            </div>

            {totpQr && (
              <form onSubmit={handleVerifyTotp} className="mt-4 space-y-3 border-t border-slate-800 pt-3">
                <img
                  src={totpQr}
                  alt="TOTP authenticator QR code"
                  className="h-36 w-36 rounded bg-white p-1"
                />
                <p className="font-mono text-xs text-slate-300">Secret: {totpSecret}</p>
                <div className="flex gap-2">
                  <input
                    type="text"
                    inputMode="numeric"
                    required
                    placeholder="Enter 6-digit code"
                    value={totpVerifyCode}
                    onChange={(e) => setTotpVerifyCode(e.target.value)}
                    className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100"
                  />
                  <button
                    type="submit"
                    className="rounded-lg bg-amber-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-amber-400"
                  >
                    Verify TOTP
                  </button>
                </div>
              </form>
            )}
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
            <h2 className="mb-2 text-sm font-semibold text-slate-200">
              Audit Log Hash Chain Integrity
            </h2>
            <p className="mb-3 text-xs text-slate-400">
              Append-only SHA-256 hash chain with restricted database privileges and signed checkpoints.
            </p>
            <button
              type="button"
              onClick={handleVerifyAuditChain}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-100 hover:bg-slate-700"
            >
              <RefreshCw className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
              <span>Verify audit chain</span>
            </button>
            {auditStatus && (
              <div className="mt-3 rounded-lg border border-slate-800 bg-slate-950 p-2.5 text-xs">
                <p className={auditStatus.valid ? "text-emerald-300" : "text-red-300"}>
                  Status: {auditStatus.valid ? "VALID" : "TAMPERING DETECTED"} (
                  {auditStatus.totalEntries} entries checked)
                </p>
                {auditStatus.reason && (
                  <p className="mt-1 text-red-200">{auditStatus.reason}</p>
                )}
              </div>
            )}
          </div>

          {exportKey && (
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 lg:col-span-2">
              <h2 className="mb-1 text-sm font-semibold text-slate-200">
                Evidence Export Bundle Signing Key (Ed25519)
              </h2>
              <p className="mb-2 text-xs text-slate-400">
                Compare this SHA-256 fingerprint with the fingerprint printed by verify-bundle.py before trusting an exported evidence bundle.
              </p>
              <p className="mb-2 break-all font-mono text-xs text-amber-300">
                Fingerprint (SHA-256): {exportKey.fingerprintSha256}
              </p>
              <pre className="overflow-x-auto rounded border border-slate-800 bg-slate-950 p-2 font-mono text-[11px] text-slate-300">
                {exportKey.publicKeyPem}
              </pre>
            </div>
          )}
        </section>
      </main>
    </div>
  );
}
