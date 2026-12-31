import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { recoveryCodes, sessions } from "@/db/schema";
import { and, eq, isNull } from "drizzle-orm";
import { getCurrentUser, isReauthFresh, verifyCsrfOrigin } from "@/lib/auth";
import { hmacSha256Hex, randomToken } from "@/lib/crypto";
import { appendAuditLog } from "@/lib/audit";

const consumeSchema = z.object({
  code: z.string().min(8).max(32),
});

export async function POST() {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const user = await getCurrentUser({ allowUnverifiedMfa: true });
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }

  if (user.totpEnabled && !isReauthFresh(user.reauthVerifiedAt, 5)) {
    return NextResponse.json(
      { error: "Re-authentication within the last 5 minutes is required." },
      { status: 401 }
    );
  }

  const plaintextCodes = Array.from({ length: 8 }, () =>
    randomToken(6).toUpperCase().slice(0, 10)
  );

  await db.transaction(async (tx) => {
    await tx.delete(recoveryCodes).where(eq(recoveryCodes.userId, user.id));
    await tx.insert(recoveryCodes).values(
      plaintextCodes.map((c) => ({
        userId: user.id,
        codeHash: hmacSha256Hex(`${user.id}:${c}`),
      }))
    );
  });

  await appendAuditLog({
    actorId: user.id,
    action: "auth.recovery_codes_generated",
    targetType: "user",
    targetId: user.id,
  });

  return NextResponse.json({ codes: plaintextCodes });
}

export async function PUT(req: Request) {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const user = await getCurrentUser({ allowUnverifiedMfa: true });
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }

  const body = await req.json().catch(() => null);
  const parsed = consumeSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid recovery code" }, { status: 400 });
  }

  const normalized = parsed.data.code.trim().toUpperCase();
  const codeHash = hmacSha256Hex(`${user.id}:${normalized}`);
  const now = new Date();

  const [consumed] = await db
    .update(recoveryCodes)
    .set({ usedAt: now })
    .where(
      and(
        eq(recoveryCodes.userId, user.id),
        eq(recoveryCodes.codeHash, codeHash),
        isNull(recoveryCodes.usedAt)
      )
    )
    .returning();

  if (!consumed) {
    return NextResponse.json({ error: "Invalid or already used recovery code." }, { status: 401 });
  }

  await db
    .update(sessions)
    .set({ mfaVerifiedAt: now, reauthVerifiedAt: now })
    .where(eq(sessions.id, user.sessionId));

  await appendAuditLog({
    actorId: user.id,
    action: "auth.recovery_code_used",
    targetType: "recovery_code",
    targetId: consumed.id,
  });

  return NextResponse.json({ ok: true });
}
