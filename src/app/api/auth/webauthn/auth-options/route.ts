import { NextResponse } from "next/server";
import { generateAuthenticationOptions } from "@simplewebauthn/server";
import { db } from "@/db";
import { authChallenges, users, webauthnCredentials } from "@/db/schema";
import { eq } from "drizzle-orm";

export async function POST(req: Request) {
  const body = await req.json().catch(() => ({}));
  const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : null;

  let allowCredentials: Array<{ id: string; transports?: AuthenticatorTransport[] }> | undefined;
  let userId: string | null = null;

  if (email) {
    const [user] = await db
      .select({ id: users.id })
      .from(users)
      .where(eq(users.email, email))
      .limit(1);
    if (user) {
      userId = user.id;
      const creds = await db
        .select({ id: webauthnCredentials.id, transports: webauthnCredentials.transports })
        .from(webauthnCredentials)
        .where(eq(webauthnCredentials.userId, user.id));
      allowCredentials = creds.map((c) => ({
        id: c.id,
        transports: (c.transports ?? []) as AuthenticatorTransport[],
      }));
    }
  }

  const rpID = process.env.WEBAUTHN_RP_ID ?? "localhost";
  const options = await generateAuthenticationOptions({
    rpID,
    userVerification: "preferred",
    allowCredentials,
  });

  const [challengeRow] = await db
    .insert(authChallenges)
    .values({
      userId,
      challenge: options.challenge,
      purpose: "webauthn_auth",
      expiresAt: new Date(Date.now() + 5 * 60_000),
    })
    .returning({ id: authChallenges.id });

  return NextResponse.json({ options, challengeId: challengeRow!.id });
}
