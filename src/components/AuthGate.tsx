"use client";

import React, { useState } from "react";
import { startAuthentication } from "@simplewebauthn/browser";
import { KeyRound, Lock } from "lucide-react";

interface AuthGateProps {
  onAuthenticated: () => void;
}

export function AuthGate({ onAuthenticated }: AuthGateProps) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [recoveryCode, setRecoveryCode] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);
  const [mfaRequired, setMfaRequired] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function handlePasswordLogin(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email,
          password,
          totpCode: mfaRequired && !useRecovery ? totpCode : undefined,
          recoveryCode: mfaRequired && useRecovery ? recoveryCode : undefined,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        if (data.mfaRequired) {
          setMfaRequired(true);
          setError("Enter your 6-digit authenticator code to continue.");
        } else {
          setError(data.error ?? "Sign-in failed.");
        }
        return;
      }
      onAuthenticated();
    } catch {
      setError("Network error while contacting IR Command server.");
    } finally {
      setLoading(false);
    }
  }

  async function handlePasskeyLogin() {
    setError(null);
    setLoading(true);
    try {
      const optRes = await fetch("/api/auth/webauthn/auth-options", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: email || undefined }),
      });
      const { options, challengeId } = await optRes.json();
      const assertion = await startAuthentication({ optionsJSON: options });

      const verRes = await fetch("/api/auth/webauthn/auth-verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ challengeId, response: assertion }),
      });
      const verData = await verRes.json();
      if (!verRes.ok) {
        setError(verData.error ?? "Passkey authentication failed.");
        return;
      }
      onAuthenticated();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Passkey sign-in cancelled or failed.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <main className="mx-auto flex min-h-screen max-w-md flex-col justify-center px-4 py-12">
      <div className="rounded-xl border border-slate-800 bg-slate-900/90 p-6 shadow-2xl">
        <div className="mb-6 flex items-center gap-3">
          <img
            src="/icon-192x192.png"
            alt="IR Command logo"
            className="h-10 w-10 rounded-lg border border-slate-700 object-cover"
          />
          <div>
            <h1 className="text-xl font-bold tracking-tight text-slate-50">IR Command</h1>
            <p className="text-xs text-slate-400">
              Out-of-Band Incident Response | Tactics Solutions
            </p>
          </div>
        </div>

        <form onSubmit={handlePasswordLogin} className="space-y-4">
          <div>
            <label htmlFor="email" className="mb-1 block text-sm font-medium text-slate-300">
              Email address
            </label>
            <input
              id="email"
              type="email"
              autoComplete="username"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-amber-400 focus:outline-none focus:ring-2 focus:ring-amber-400/30"
              placeholder="responder@organisation.local"
            />
          </div>

          <div>
            <label htmlFor="password" className="mb-1 block text-sm font-medium text-slate-300">
              Password
            </label>
            <input
              id="password"
              type="password"
              autoComplete="current-password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-amber-400 focus:outline-none focus:ring-2 focus:ring-amber-400/30"
            />
          </div>

          {mfaRequired && (
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <label htmlFor="mfa-input" className="block text-sm font-medium text-amber-300">
                  {useRecovery ? "One-time recovery code" : "Authenticator code (TOTP)"}
                </label>
                <button
                  type="button"
                  onClick={() => {
                    setUseRecovery((v) => !v);
                    setError(null);
                  }}
                  className="text-xs text-slate-400 underline hover:text-slate-200"
                >
                  {useRecovery ? "Use authenticator code" : "Use a recovery code"}
                </button>
              </div>
              {useRecovery ? (
                <input
                  id="mfa-input"
                  type="text"
                  required
                  value={recoveryCode}
                  onChange={(e) => setRecoveryCode(e.target.value)}
                  className="w-full rounded-lg border border-amber-500/60 bg-slate-950 px-3 py-2 font-mono text-sm tracking-widest text-slate-100 focus:border-amber-400 focus:outline-none focus:ring-2 focus:ring-amber-400/30"
                  placeholder="10-character recovery code"
                />
              ) : (
                <input
                  id="mfa-input"
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  required
                  value={totpCode}
                  onChange={(e) => setTotpCode(e.target.value)}
                  className="w-full rounded-lg border border-amber-500/60 bg-slate-950 px-3 py-2 text-sm tracking-widest text-slate-100 focus:border-amber-400 focus:outline-none focus:ring-2 focus:ring-amber-400/30"
                  placeholder="123456"
                />
              )}
            </div>
          )}

          {error && (
            <div
              role="alert"
              className="rounded-lg border border-red-500/50 bg-red-950/60 px-3 py-2 text-sm text-red-200"
            >
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="flex w-full items-center justify-center gap-2 rounded-lg bg-amber-500 px-4 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-amber-400 disabled:opacity-50"
          >
            <Lock className="h-4 w-4" aria-hidden="true" />
            <span>{loading ? "Signing in..." : "Sign in locally"}</span>
          </button>
        </form>

        <div className="my-5 flex items-center gap-3">
          <div className="h-px flex-1 bg-slate-800" />
          <span className="text-xs uppercase tracking-wider text-slate-500">or</span>
          <div className="h-px flex-1 bg-slate-800" />
        </div>

        <button
          type="button"
          onClick={handlePasskeyLogin}
          disabled={loading}
          className="flex w-full items-center justify-center gap-2 rounded-lg border border-slate-700 bg-slate-800/80 px-4 py-2.5 text-sm font-medium text-slate-100 transition hover:bg-slate-800 disabled:opacity-50"
        >
          <KeyRound className="h-4 w-4 text-amber-400" aria-hidden="true" />
          <span>Sign in with Passkey (WebAuthn)</span>
        </button>
      </div>
    </main>
  );
}
