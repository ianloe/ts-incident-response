import { NextResponse } from "next/server";
import { verifyRegistrationResponse } from "@simplewebauthn/server";
import { db } from "@/db";
import { authChallenges, sessions, webauthnCredentials } from "@/db/schema";
import { and, desc, eq, gt } from "drizzle-orm";
import { getCurrentUser, isReauthFresh, verifyCsrfOrigin } from "@/lib/auth";
import { appendAuditLog } from "@/lib/audit";
import { checkRateLimitDb, extractClientIp } from "@/lib/rate-limit";

export async function POST(req: Request) {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const user = await getCurrentUser({ allowUnverifiedMfa: true });
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }

  const ip = extractClientIp(req);
  const rl = await checkRateLimitDb(`webauthn_reg_ver:${user.id}:${ip}`, 10, 60_000);
  if (!rl.allowed) {
    return NextResponse.json(
      { error: "Too many passkey verification attempts." },
      { status: 429, headers: { "Retry-After": String(rl.retryAfterSec) } }
    );
  }

  const existingCreds = await db
    .select({ id: webauthnCredentials.id })
    .from(webauthnCredentials)
    .where(eq(webauthnCredentials.userId, user.id))
    .limit(1);
  if ((user.totpEnabled || existingCreds.length > 0) && !isReauthFresh(user.reauthVerifiedAt, 5)) {
    return NextResponse.json(
      { error: "Re-authentication within the last 5 minutes is required." },
      { status: 401 }
    );
  }

  const body = await req.json().catch(() => null);
  if (!body || !body.response) {
    return NextResponse.json({ error: "Invalid WebAuthn payload" }, { status: 400 });
  }

  const [latestChallenge] = await db
    .select()
    .from(authChallenges)
    .where(
      and(
        eq(authChallenges.userId, user.id),
        eq(authChallenges.purpose, "webauthn_register"),
        gt(authChallenges.expiresAt, new Date())
      )
    )
    .orderBy(desc(authChallenges.createdAt))
    .limit(1);

  if (!latestChallenge) {
    return NextResponse.json({ error: "Registration challenge expired" }, { status: 400 });
  }

  // Single-use challenge: consume BEFORE verification so failed attempts cannot reuse it
  const [challengeRow] = await db
    .delete(authChallenges)
    .where(eq(authChallenges.id, latestChallenge.id))
    .returning();

  if (!challengeRow) {
    return NextResponse.json({ error: "Registration challenge already used" }, { status: 400 });
  }

  const rpID = process.env.WEBAUTHN_RP_ID ?? "localhost";
  const expectedOrigin = process.env.WEBAUTHN_ORIGIN ?? "http://localhost:3000";

  const verification = await verifyRegistrationResponse({
    response: body.response,
    expectedChallenge: challengeRow.challenge,
    expectedOrigin,
    expectedRPID: rpID,
    requireUserVerification: true,
  });

  if (!verification.verified || !verification.registrationInfo) {
    return NextResponse.json({ error: "Passkey verification failed" }, { status: 400 });
  }

  const { credential, credentialDeviceType, credentialBackedUp } =
    verification.registrationInfo;

  const now = new Date();
  await db.transaction(async (tx) => {
    await tx.insert(webauthnCredentials).values({
      id: credential.id,
      userId: user.id,
      publicKey: Buffer.from(credential.publicKey).toString("base64url"),
      counter: credential.counter,
      transports: credential.transports ?? [],
      deviceType: credentialDeviceType,
      backedUp: credentialBackedUp,
      label: typeof body.label === "string" && body.label.trim() ? body.label.trim() : "Passkey",
    });
    await tx
      .update(sessions)
      .set({ mfaVerifiedAt: now, reauthVerifiedAt: now })
      .where(eq(sessions.id, user.sessionId));
  });

  await appendAuditLog({
    actorId: user.id,
    action: "auth.passkey_registered",
    targetType: "webauthn_credential",
    targetId: credential.id,
  });

  return NextResponse.json({ ok: true, credentialId: credential.id });
}
