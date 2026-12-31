import { NextResponse } from "next/server";
import { cookies } from "next/headers";
import { db } from "@/db";
import { sessions } from "@/db/schema";
import { eq } from "drizzle-orm";
import { getCurrentUser, SESSION_COOKIE_NAME } from "@/lib/auth";
import { sha256Hex } from "@/lib/crypto";

export async function GET() {
  const user = await getCurrentUser({
    allowMustChangePassword: true,
    allowUnverifiedMfa: true,
  });
  if (!user) {
    let revoked = false;
    const rawToken = (await cookies()).get(SESSION_COOKIE_NAME)?.value;
    if (rawToken) {
      const [sess] = await db
        .select({ revokedAt: sessions.revokedAt })
        .from(sessions)
        .where(eq(sessions.tokenHash, sha256Hex(rawToken)))
        .limit(1);
      if (sess?.revokedAt) {
        revoked = true;
      }
    }
    return NextResponse.json({ authenticated: false, revoked }, { status: 401 });
  }
  return NextResponse.json(
    {
      authenticated: true,
      serverTimeUtc: new Date().toISOString(),
      user: {
        id: user.id,
        email: user.email,
        displayName: user.displayName,
        orgRole: user.orgRole,
        timezone: user.timezone,
        totpEnabled: user.totpEnabled,
        mustChangePassword: user.mustChangePassword,
        mfaVerified: Boolean(user.mfaVerifiedAt),
        mustEnrollMfa: !user.mfaVerifiedAt,
      },
    },
    { headers: { "Cache-Control": "no-store" } }
  );
}
