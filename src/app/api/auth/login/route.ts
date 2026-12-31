import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { totpSecrets, users } from "@/db/schema";
import { eq } from "drizzle-orm";
import {
  createSession,
  setSessionCookie,
  verifyCsrfOrigin,
  verifyPassword,
} from "@/lib/auth";
import { checkIpRateLimitDb, checkRateLimitDb, extractClientIp, resetRateLimitDb } from "@/lib/rate-limit";
import { hash } from "@node-rs/argon2";
import { appendAuditLog } from "@/lib/audit";
import { sha256Hex } from "@/lib/crypto";
import { decryptSecret } from "@/lib/crypto";
import { verifySync } from "otplib";

const loginSchema = z.object({
  email: z.string().email(),
  password: z.string().min(1),
  totpCode: z.string().optional(),
});

export async function POST(req: Request) {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const body = await req.json().catch(() => null);
  const parsed = loginSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid credentials format" }, { status: 400 });
  }

  const email = parsed.data.email.trim().toLowerCase();
  const ip = extractClientIp(req);

  const [ipRl, acctRl] = await Promise.all([
    checkIpRateLimitDb("login", ip, 15, 60_000),
    checkRateLimitDb(`login:acct:${email}`, 5, 60_000),
  ]);
  if (!ipRl.allowed || !acctRl.allowed) {
    const retry = Math.max(ipRl.retryAfterSec, acctRl.retryAfterSec);
    return NextResponse.json(
      { error: "Too many sign-in attempts. Please wait and try again." },
      { status: 429, headers: { "Retry-After": String(retry) } }
    );
  }

  const [user] = await db
    .select()
    .from(users)
    .where(eq(users.email, email))
    .limit(1);

  if (!user || !user.passwordHash || !user.isActive) {
    // Constant-time mitigation: perform dummy Argon2 work so timing matches real account checks
    await hash(parsed.data.password, { memoryCost: 19456, timeCost: 2, parallelism: 1 }).catch(() => {});
    await appendAuditLog({
      action: "auth.login_failed",
      targetType: "user",
      targetId: email,
      payload: { reason: "invalid_credentials", ip },
    });
    return NextResponse.json({ error: "Invalid email or password" }, { status: 401 });
  }

  const validPassword = await verifyPassword(user.passwordHash, parsed.data.password);
  if (!validPassword) {
    await appendAuditLog({
      actorId: user.id,
      action: "auth.login_failed",
      targetType: "user",
      targetId: user.id,
      payload: { reason: "wrong_password", ip },
    });
    return NextResponse.json({ error: "Invalid email or password" }, { status: 401 });
  }

  let mfaVerified = false;
  if (user.totpEnabled) {
    if (!parsed.data.totpCode) {
      return NextResponse.json(
        { error: "MFA code required", mfaRequired: true },
        { status: 401 }
      );
    }
    const [totpRow] = await db
      .select()
      .from(totpSecrets)
      .where(eq(totpSecrets.userId, user.id))
      .limit(1);
    if (!totpRow || !totpRow.encryptedSecret) {
      return NextResponse.json({ error: "MFA configuration missing" }, { status: 500 });
    }
    const code = parsed.data.totpCode.trim();
    const codeHash = sha256Hex(`${user.id}:${code}`);
    if (
      totpRow.lastUsedCodeHash === codeHash &&
      totpRow.lastUsedAt &&
      Date.now() - totpRow.lastUsedAt.getTime() < 90_000
    ) {
      return NextResponse.json({ error: "Replayed MFA code rejected" }, { status: 401 });
    }
    const secret = decryptSecret(totpRow.encryptedSecret);
    const result = verifySync({ token: code, secret });
    if (!result.valid) {
      await appendAuditLog({
        actorId: user.id,
        action: "auth.mfa_failed",
        targetType: "user",
        targetId: user.id,
        payload: { method: "totp", ip },
      });
      return NextResponse.json({ error: "Invalid MFA code" }, { status: 401 });
    }
    await db
      .update(totpSecrets)
      .set({ lastUsedCodeHash: codeHash, lastUsedAt: new Date() })
      .where(eq(totpSecrets.userId, user.id));
    mfaVerified = true;
  }

  const { rawToken, sessionId, expiresAt } = await createSession({
    userId: user.id,
    mfaVerified,
    userAgent: req.headers.get("user-agent"),
    ipAddress: ip,
  });

  await setSessionCookie(rawToken, expiresAt);
  await resetRateLimitDb(`login:acct:${email}`);
  await db.update(users).set({ lastLoginAt: new Date() }).where(eq(users.id, user.id));

  await appendAuditLog({
    actorId: user.id,
    action: "auth.login_success",
    targetType: "session",
    targetId: sessionId,
    payload: { method: mfaVerified ? "password_totp" : "password_only", ip },
  });

  return NextResponse.json({
    user: {
      id: user.id,
      email: user.email,
      displayName: user.displayName,
      orgRole: user.orgRole,
      timezone: user.timezone,
      totpEnabled: user.totpEnabled,
      mfaVerified,
    },
  });
}
