import { NextResponse } from "next/server";
import { generateAuthenticationOptions } from "@simplewebauthn/server";
import { db } from "@/db";
import { authChallenges } from "@/db/schema";
import { checkRateLimitDb, extractClientIp } from "@/lib/rate-limit";

export async function POST(req: Request) {
  const ip = extractClientIp(req);
  const ipLimit = await checkRateLimitDb(`webauthn_opts:ip:${ip}`, 20, 60_000);
  if (!ipLimit.allowed) {
    return NextResponse.json(
      { error: "Too many authentication requests. Please wait." },
      { status: 429, headers: { "Retry-After": String(ipLimit.retryAfterSec) } }
    );
  }

  // Never enumerate registered credentials for an unauthenticated email
  const rpID = process.env.WEBAUTHN_RP_ID ?? "localhost";
  const options = await generateAuthenticationOptions({
    rpID,
    userVerification: "required",
  });

  const [challengeRow] = await db
    .insert(authChallenges)
    .values({
      userId: null,
      challenge: options.challenge,
      purpose: "webauthn_auth",
      expiresAt: new Date(Date.now() + 5 * 60_000),
    })
    .returning({ id: authChallenges.id });

  return NextResponse.json({ options, challengeId: challengeRow!.id });
}
