import { NextResponse } from "next/server";
import {
  clearSessionCookie,
  getCurrentUser,
  revokeSession,
  verifyCsrfOrigin,
} from "@/lib/auth";
import { appendAuditLog } from "@/lib/audit";

export async function POST() {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const user = await getCurrentUser();
  if (user) {
    await revokeSession(user.sessionId, "user_logout");
    await appendAuditLog({
      actorId: user.id,
      action: "auth.logout",
      targetType: "session",
      targetId: user.sessionId,
    });
  }

  await clearSessionCookie();
  return NextResponse.json({ ok: true });
}
