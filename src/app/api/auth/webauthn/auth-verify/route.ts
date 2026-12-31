import { NextResponse } from "next/server";
import { verifyAuthenticationResponse } from "@simplewebauthn/server";
import { db } from "@/db";
import { authChallenges, users, webauthnCredentials } from "@/db/schema";
import { and, eq, gt } from "drizzle-orm";
import { createSession, setSessionCookie, verifyCsrfOrigin } from "@/lib/auth";
import { appendAuditLog } from "@/lib/audit";
import { checkRateLimitDb, extractClientIp } from "@/lib/rate-limit";

export async function POST(req: Request) {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const ip = extractClientIp(req);
  const ipRl = await checkRateLimitDb(`webauthn_auth_ver:ip:${ip}`, 15, 60_000);
  if (!ipRl.allowed) {
    return NextResponse.json(
      { error: "Too many passkey authentication attempts." },
      { status: 429, headers: { "Retry-After": String(ipRl.retryAfterSec) } }
    );
  }

  const body = await req.json().catch(() => null);
  if (!body?.response || !body?.challengeId) {
    return NextResponse.json({ error: "Invalid authentication payload" }, { status: 400 });
  }

  // Single-use challenge: atomically consume BEFORE verification
  const [challengeRow] = await db
    .delete(authChallenges)
    .where(
      and(
        eq(authChallenges.id, String(body.challengeId)),
        eq(authChallenges.purpose, "webauthn_auth"),
        gt(authChallenges.expiresAt, new Date())
      )
    )
    .returning();

  if (!challengeRow) {
    return NextResponse.json({ error: "Authentication challenge expired or used" }, { status: 400 });
  }

  const credentialId = String(body.response.id ?? "");
  const [credRow] = await db
    .select()
    .from(webauthnCredentials)
    .where(eq(webauthnCredentials.id, credentialId))
    .limit(1);

  if (!credRow) {
    return NextResponse.json({ error: "Unknown passkey credential" }, { status: 401 });
  }

  if (challengeRow.userId && challengeRow.userId !== credRow.userId) {
    return NextResponse.json({ error: "Challenge does not belong to credential user" }, { status: 401 });
  }

  const [user] = await db
    .select()
    .from(users)
    .where(eq(users.id, credRow.userId))
    .limit(1);

  if (!user || !user.isActive) {
    return NextResponse.json({ error: "Account unavailable" }, { status: 401 });
  }

  const rpID = process.env.WEBAUTHN_RP_ID ?? "localhost";
  const expectedOrigin = process.env.WEBAUTHN_ORIGIN ?? "http://localhost:3000";

  const verification = await verifyAuthenticationResponse({
    response: body.response,
    expectedChallenge: challengeRow.challenge,
    expectedOrigin,
    expectedRPID: rpID,
    requireUserVerification: true,
    credential: {
      id: credRow.id,
      publicKey: Buffer.from(credRow.publicKey, "base64url"),
      counter: credRow.counter,
      transports: (credRow.transports ?? []) as AuthenticatorTransport[],
    },
  });

  if (!verification.verified) {
    return NextResponse.json({ error: "Passkey verification failed" }, { status: 401 });
  }

  await db
    .update(webauthnCredentials)
    .set({
      counter: verification.authenticationInfo.newCounter,
      lastUsedAt: new Date(),
    })
    .where(eq(webauthnCredentials.id, credRow.id));

  const { rawToken, sessionId, expiresAt } = await createSession({
    userId: user.id,
    mfaVerified: true,
    userAgent: req.headers.get("user-agent"),
    ipAddress: ip,
  });

  await setSessionCookie(rawToken, expiresAt);
  await db.update(users).set({ lastLoginAt: new Date() }).where(eq(users.id, user.id));

  await appendAuditLog({
    actorId: user.id,
    action: "auth.login_success",
    targetType: "session",
    targetId: sessionId,
    payload: { method: "webauthn_passkey", credentialId: credRow.id, ip },
  });

  return NextResponse.json({
    user: {
      id: user.id,
      email: user.email,
      displayName: user.displayName,
      orgRole: user.orgRole,
      timezone: user.timezone,
      totpEnabled: user.totpEnabled,
      mustChangePassword: user.mustChangePassword,
      mfaVerified: true,
    },
  });
}
