import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { sessions, totpSecrets, users } from "@/db/schema";
import { eq } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { decryptSecret } from "@/lib/crypto";
import { appendAuditLog } from "@/lib/audit";
import { verifySync } from "otplib";

const verifySchema = z.object({
  code: z.string().min(6).max(8),
});

export async function POST(req: Request) {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }

  const body = await req.json().catch(() => null);
  const parsed = verifySchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid TOTP code" }, { status: 400 });
  }

  const [totpRow] = await db
    .select()
    .from(totpSecrets)
    .where(eq(totpSecrets.userId, user.id))
    .limit(1);

  if (!totpRow) {
    return NextResponse.json({ error: "TOTP setup not initiated" }, { status: 400 });
  }

  const secret = decryptSecret(totpRow.encryptedSecret);
  const result = verifySync({ token: parsed.data.code.trim(), secret });
  if (!result.valid) {
    return NextResponse.json({ error: "Verification code did not match" }, { status: 400 });
  }

  const now = new Date();
  await db.transaction(async (tx) => {
    await tx
      .update(totpSecrets)
      .set({ verifiedAt: now })
      .where(eq(totpSecrets.userId, user.id));
    await tx.update(users).set({ totpEnabled: true }).where(eq(users.id, user.id));
    await tx
      .update(sessions)
      .set({ mfaVerifiedAt: now, reauthVerifiedAt: now })
      .where(eq(sessions.id, user.sessionId));
  });

  await appendAuditLog({
    actorId: user.id,
    action: "auth.totp_enabled",
    targetType: "user",
    targetId: user.id,
  });

  return NextResponse.json({ ok: true, totpEnabled: true });
}
