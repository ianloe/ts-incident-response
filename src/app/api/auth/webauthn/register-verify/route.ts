import { NextResponse } from "next/server";
import { verifyRegistrationResponse } from "@simplewebauthn/server";
import { db } from "@/db";
import { authChallenges, webauthnCredentials } from "@/db/schema";
import { and, desc, eq, gt } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { appendAuditLog } from "@/lib/audit";

export async function POST(req: Request) {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }

  const body = await req.json().catch(() => null);
  if (!body || !body.response) {
    return NextResponse.json({ error: "Invalid WebAuthn payload" }, { status: 400 });
  }

  const [challengeRow] = await db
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

  if (!challengeRow) {
    return NextResponse.json({ error: "Registration challenge expired" }, { status: 400 });
  }

  const rpID = process.env.WEBAUTHN_RP_ID ?? "localhost";
  const expectedOrigin = process.env.WEBAUTHN_ORIGIN ?? "http://localhost:3000";

  const verification = await verifyRegistrationResponse({
    response: body.response,
    expectedChallenge: challengeRow.challenge,
    expectedOrigin,
    expectedRPID: rpID,
  });

  if (!verification.verified || !verification.registrationInfo) {
    return NextResponse.json({ error: "Passkey verification failed" }, { status: 400 });
  }

  const { credential, credentialDeviceType, credentialBackedUp } =
    verification.registrationInfo;

  await db.insert(webauthnCredentials).values({
    id: credential.id,
    userId: user.id,
    publicKey: Buffer.from(credential.publicKey).toString("base64url"),
    counter: credential.counter,
    transports: credential.transports ?? [],
    deviceType: credentialDeviceType,
    backedUp: credentialBackedUp,
    label: typeof body.label === "string" && body.label.trim() ? body.label.trim() : "Passkey",
  });

  await db.delete(authChallenges).where(eq(authChallenges.id, challengeRow.id));

  await appendAuditLog({
    actorId: user.id,
    action: "auth.passkey_registered",
    targetType: "webauthn_credential",
    targetId: credential.id,
  });

  return NextResponse.json({ ok: true, credentialId: credential.id });
}
