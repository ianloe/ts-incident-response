import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { sessions } from "@/db/schema";
import { and, eq, isNull } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { appendAuditLog } from "@/lib/audit";

const revokeSchema = z.object({
  targetUserId: z.string().uuid().optional(),
  reason: z.string().min(3).max(200).default("administrative_revocation"),
});

export async function POST(req: Request) {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }

  const body = await req.json().catch(() => ({}));
  const parsed = revokeSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid request" }, { status: 400 });
  }

  const targetUserId = parsed.data.targetUserId ?? user.id;
  if (targetUserId !== user.id && user.orgRole !== "administrator") {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  const revoked = await db
    .update(sessions)
    .set({ revokedAt: new Date(), revokeReason: parsed.data.reason })
    .where(and(eq(sessions.userId, targetUserId), isNull(sessions.revokedAt)))
    .returning({ id: sessions.id });

  await appendAuditLog({
    actorId: user.id,
    action: "auth.sessions_revoked",
    targetType: "user",
    targetId: targetUserId,
    payload: { count: revoked.length, reason: parsed.data.reason },
  });

  return NextResponse.json({ revokedCount: revoked.length });
}
