import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { sessions, totpSecrets, users } from "@/db/schema";
import { eq } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { decryptSecret, sha256Hex } from "@/lib/crypto";
import { appendAuditLog } from "@/lib/audit";
import { checkIpRateLimitDb, checkRateLimitDb, extractClientIp } from "@/lib/rate-limit";
import { verifySync } from "otplib";

const verifySchema = z.object({
  code: z.string().min(6).max(8),
});

export async function POST(req: Request) {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const user = await getCurrentUser({ allowUnverifiedMfa: true });
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }

  const ip = extractClientIp(req);
  const [ipRl, acctRl] = await Promise.all([
    checkIpRateLimitDb("totp", ip, 15, 60_000),
    checkRateLimitDb(`totp:acct:${user.id}`, 5, 60_000),
  ]);
  if (!ipRl.allowed || !acctRl.allowed) {
    return NextResponse.json(
      { error: "Too many MFA verification attempts. Please wait." },
      {
        status: 429,
        headers: { "Retry-After": String(Math.max(ipRl.retryAfterSec, acctRl.retryAfterSec)) },
      }
    );
  }

  const body = await req.json().catch(() => null);
  const parsed = verifySchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid TOTP code" }, { status: 400 });
  }

  const [totpRow] = await db
    .select()
    .from(totpSecrets)
    .where(eq(totpSecrets.userId, user.id))
    .limit(1);

  if (!totpRow) {
    return NextResponse.json({ error: "TOTP setup not initiated" }, { status: 400 });
  }

  const code = parsed.data.code.trim();
  const codeHash = sha256Hex(`${user.id}:${code}`);
  if (
    totpRow.lastUsedCodeHash === codeHash &&
    totpRow.lastUsedAt &&
    Date.now() - totpRow.lastUsedAt.getTime() < 90_000
  ) {
    return NextResponse.json(
      { error: "This TOTP code has already been used. Wait for the next code." },
      { status: 400 }
    );
  }

  // Verify against pending secret first if present, otherwise active secret
  const targetEncrypted = totpRow.pendingEncryptedSecret ?? totpRow.encryptedSecret;
  if (!targetEncrypted) {
    return NextResponse.json({ error: "TOTP secret missing" }, { status: 400 });
  }

  const secret = decryptSecret(targetEncrypted);
  const result = verifySync({ token: code, secret, epochTolerance: 30 });
  if (!result.valid) {
    return NextResponse.json({ error: "Verification code did not match" }, { status: 400 });
  }

  const now = new Date();
  await db.transaction(async (tx) => {
    await tx
      .update(totpSecrets)
      .set({
        encryptedSecret: targetEncrypted,
        pendingEncryptedSecret: null,
        lastUsedCodeHash: codeHash,
        lastUsedAt: now,
        verifiedAt: now,
      })
      .where(eq(totpSecrets.userId, user.id));

    await tx.update(users).set({ totpEnabled: true }).where(eq(users.id, user.id));
    await tx
      .update(sessions)
      .set({ mfaVerifiedAt: now, reauthVerifiedAt: now })
      .where(eq(sessions.id, user.sessionId));
  });

  await appendAuditLog({
    actorId: user.id,
    action: "auth.totp_verified",
    targetType: "user",
    targetId: user.id,
  });

  return NextResponse.json({ ok: true, totpEnabled: true });
}
