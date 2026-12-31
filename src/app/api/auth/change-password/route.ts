import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { sessions, users, webauthnCredentials } from "@/db/schema";
import { and, eq, isNull, ne } from "drizzle-orm";
import { hash } from "@node-rs/argon2";
import { getCurrentUser, verifyCsrfOrigin, verifyPassword } from "@/lib/auth";
import { appendAuditLog } from "@/lib/audit";

const changePasswordSchema = z.object({
  currentPassword: z.string().min(1),
  newPassword: z.string().min(14).max(128),
});

export async function POST(req: Request) {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const user = await getCurrentUser({
    allowMustChangePassword: true,
    allowUnverifiedMfa: true,
  });
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }
  if (!user.mfaVerifiedAt) {
    const [hasPasskey] = await db
      .select({ id: webauthnCredentials.id })
      .from(webauthnCredentials)
      .where(eq(webauthnCredentials.userId, user.id))
      .limit(1);
    if (user.totpEnabled || hasPasskey) {
      return NextResponse.json({ error: "MFA verification required" }, { status: 401 });
    }
  }

  const body = await req.json().catch(() => null);
  const parsed = changePasswordSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "New password must be at least 14 characters." },
      { status: 400 }
    );
  }

  const [dbUser] = await db
    .select({ passwordHash: users.passwordHash })
    .from(users)
    .where(eq(users.id, user.id))
    .limit(1);

  if (!dbUser?.passwordHash) {
    return NextResponse.json({ error: "Password authentication not configured" }, { status: 400 });
  }

  const validCurrent = await verifyPassword(dbUser.passwordHash, parsed.data.currentPassword);
  if (!validCurrent) {
    return NextResponse.json({ error: "Current password is incorrect." }, { status: 401 });
  }

  const newHash = await hash(parsed.data.newPassword, {
    memoryCost: 65536,
    timeCost: 3,
    parallelism: 1,
  });

  await db.transaction(async (tx) => {
    await tx
      .update(users)
      .set({
        passwordHash: newHash,
        mustChangePassword: false,
        updatedAt: new Date(),
      })
      .where(eq(users.id, user.id));

    await tx
      .update(sessions)
      .set({ revokedAt: new Date(), revokeReason: "password_changed" })
      .where(
        and(
          eq(sessions.userId, user.id),
          ne(sessions.id, user.sessionId),
          isNull(sessions.revokedAt)
        )
      );
  });

  await appendAuditLog({
    actorId: user.id,
    action: "auth.password_changed",
    targetType: "user",
    targetId: user.id,
  });

  return NextResponse.json({ ok: true });
}
