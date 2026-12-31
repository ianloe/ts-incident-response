import { cookies, headers } from "next/headers";
import { db } from "@/db";
import { sessions, users } from "@/db/schema";
import { and, eq, gt, isNull } from "drizzle-orm";
import { randomToken, sha256Hex } from "./crypto";
import { verify } from "@node-rs/argon2";

export const SESSION_COOKIE_NAME = "ir_cmd_session";
const SESSION_TTL_HOURS = 12;
const REAUTH_WINDOW_MINUTES = 5;

export interface AuthenticatedUser {
  id: string;
  email: string;
  displayName: string;
  orgRole: typeof users.$inferSelect.orgRole;
  timezone: string;
  totpEnabled: boolean;
  mustChangePassword: boolean;
  sessionId: string;
  mfaVerifiedAt: Date | null;
  reauthVerifiedAt: Date | null;
}

export async function createSession(params: {
  userId: string;
  mfaVerified: boolean;
  userAgent?: string | null;
  ipAddress?: string | null;
}): Promise<{ rawToken: string; sessionId: string; expiresAt: Date }> {
  const rawToken = randomToken(32);
  const tokenHash = sha256Hex(rawToken);
  const now = new Date();
  const expiresAt = new Date(now.getTime() + SESSION_TTL_HOURS * 60 * 60 * 1000);

  const [created] = await db
    .insert(sessions)
    .values({
      userId: params.userId,
      tokenHash,
      mfaVerifiedAt: params.mfaVerified ? now : null,
      reauthVerifiedAt: params.mfaVerified ? now : null,
      userAgent: params.userAgent ?? null,
      ipAddress: params.ipAddress ?? null,
      expiresAt,
    })
    .returning({ id: sessions.id });

  return { rawToken, sessionId: created!.id, expiresAt };
}

export async function setSessionCookie(rawToken: string, expiresAt: Date) {
  const cookieStore = await cookies();
  cookieStore.set(SESSION_COOKIE_NAME, rawToken, {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    path: "/",
    expires: expiresAt,
  });
}

export async function clearSessionCookie() {
  const cookieStore = await cookies();
  cookieStore.delete(SESSION_COOKIE_NAME);
}

export async function getCurrentUser(options?: {
  allowMustChangePassword?: boolean;
  allowUnverifiedMfa?: boolean;
}): Promise<AuthenticatedUser | null> {
  const cookieStore = await cookies();
  const rawToken = cookieStore.get(SESSION_COOKIE_NAME)?.value;
  if (!rawToken) return null;

  const tokenHash = sha256Hex(rawToken);
  const now = new Date();

  const [row] = await db
    .select({
      session: sessions,
      user: users,
    })
    .from(sessions)
    .innerJoin(users, eq(sessions.userId, users.id))
    .where(
      and(
        eq(sessions.tokenHash, tokenHash),
        isNull(sessions.revokedAt),
        gt(sessions.expiresAt, now),
        eq(users.isActive, true)
      )
    )
    .limit(1);

  if (!row) return null;
  if (row.user.mustChangePassword && !options?.allowMustChangePassword) {
    return null;
  }
  if (!row.session.mfaVerifiedAt && !options?.allowUnverifiedMfa) {
    return null;
  }

  return {
    id: row.user.id,
    email: row.user.email,
    displayName: row.user.displayName,
    orgRole: row.user.orgRole,
    timezone: row.user.timezone,
    totpEnabled: row.user.totpEnabled,
    mustChangePassword: row.user.mustChangePassword,
    sessionId: row.session.id,
    mfaVerifiedAt: row.session.mfaVerifiedAt,
    reauthVerifiedAt: row.session.reauthVerifiedAt,
  };
}

export function isReauthFresh(
  reauthVerifiedAt: Date | null,
  maxMinutes = REAUTH_WINDOW_MINUTES
): boolean {
  if (!reauthVerifiedAt) return false;
  const ageMs = Date.now() - reauthVerifiedAt.getTime();
  return ageMs <= maxMinutes * 60 * 1000;
}

export async function verifyPassword(hashStr: string, plaintext: string): Promise<boolean> {
  try {
    return await verify(hashStr, plaintext);
  } catch {
    return false;
  }
}

export async function revokeSession(sessionId: string, reason: string) {
  await db
    .update(sessions)
    .set({ revokedAt: new Date(), revokeReason: reason })
    .where(eq(sessions.id, sessionId));
}

export async function verifyCsrfOrigin(): Promise<boolean> {
  const hdrs = await headers();
  const origin = hdrs.get("origin");
  const host = hdrs.get("host");
  const forwardedHost = hdrs.get("x-forwarded-host");
  if (!origin) return true; // Non-browser clients without Origin header
  try {
    const parsed = new URL(origin);
    if (host && parsed.host === host) return true;
    if (
      Number(process.env.TRUSTED_PROXY_COUNT ?? "0") > 0 &&
      forwardedHost &&
      parsed.host === forwardedHost.split(",")[0]!.trim()
    ) {
      return true;
    }
    if (process.env.APP_URL) {
      const appUrl = new URL(process.env.APP_URL);
      if (parsed.host === appUrl.host) return true;
    }
    return false;
  } catch {
    return false;
  }
}
