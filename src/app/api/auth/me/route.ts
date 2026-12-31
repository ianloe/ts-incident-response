import { NextResponse } from "next/server";
import { getCurrentUser } from "@/lib/auth";

export async function GET() {
  const user = await getCurrentUser({
    allowMustChangePassword: true,
    allowUnverifiedMfa: true,
  });
  if (!user) {
    return NextResponse.json({ authenticated: false }, { status: 401 });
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
