import { NextResponse } from "next/server";
import { generateRegistrationOptions } from "@simplewebauthn/server";
import { db } from "@/db";
import { authChallenges, webauthnCredentials } from "@/db/schema";
import { eq } from "drizzle-orm";
import { getCurrentUser, isReauthFresh, verifyCsrfOrigin } from "@/lib/auth";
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
  const rl = await checkRateLimitDb(`webauthn_reg_opts:${user.id}:${ip}`, 10, 60_000);
  if (!rl.allowed) {
    return NextResponse.json(
      { error: "Too many passkey registration attempts." },
      { status: 429, headers: { "Retry-After": String(rl.retryAfterSec) } }
    );
  }

  const existing = await db
    .select({ id: webauthnCredentials.id, transports: webauthnCredentials.transports })
    .from(webauthnCredentials)
    .where(eq(webauthnCredentials.userId, user.id));

  const hasExistingMfa = user.totpEnabled || existing.length > 0;
  if (hasExistingMfa && !isReauthFresh(user.reauthVerifiedAt, 5)) {
    return NextResponse.json(
      { error: "Re-authentication within the last 5 minutes is required to add a passkey." },
      { status: 401 }
    );
  }

  const rpID = process.env.WEBAUTHN_RP_ID ?? "localhost";
  const rpName = process.env.WEBAUTHN_RP_NAME ?? "IR Command";

  const options = await generateRegistrationOptions({
    rpName,
    rpID,
    userName: user.email,
    userDisplayName: user.displayName,
    attestationType: "none",
    excludeCredentials: existing.map((cred) => ({
      id: cred.id,
      transports: (cred.transports ?? []) as AuthenticatorTransport[],
    })),
    authenticatorSelection: {
      residentKey: "required",
      userVerification: "required",
    },
  });

  await db.insert(authChallenges).values({
    userId: user.id,
    challenge: options.challenge,
    purpose: "webauthn_register",
    expiresAt: new Date(Date.now() + 5 * 60_000),
  });

  return NextResponse.json(options);
}
