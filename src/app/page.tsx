"use client";

import React, { useCallback, useEffect, useState } from "react";
import { AuthGate } from "@/components/AuthGate";
import { IncidentWorkspace } from "@/components/IncidentWorkspace";
import { wipeOfflineStore } from "@/lib/offline-store";

interface MeResponse {
  authenticated: boolean;
  user?: {
    id: string;
    email: string;
    displayName: string;
    orgRole: string;
    timezone: string;
    totpEnabled: boolean;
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
          await wipeOfflineStore();
        }
        setUser(null);
        setState("unauthenticated");
        return;
      }
      const data: MeResponse = await res.json();
      if (data.authenticated && data.user) {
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
