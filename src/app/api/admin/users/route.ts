import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { recoveryCodes, sessions, totpSecrets, users, webauthnCredentials } from "@/db/schema";
import { and, eq, isNull } from "drizzle-orm";
import { hash } from "@node-rs/argon2";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { appendAuditLog } from "@/lib/audit";

const createUserSchema = z.object({
  email: z.string().email(),
  displayName: z.string().min(2).max(100),
  password: z.string().min(14).max(128),
  orgRole: z.enum([
    "administrator",
    "incident_commander",
    "responder",
    "evidence_custodian",
    "scribe",
    "legal_privacy",
    "communications",
    "executive",
    "external_party",
  ]),
  timezone: z.string().default("Asia/Singapore"),
});

const patchUserSchema = z.discriminatedUnion("action", [
  z.object({
    action: z.literal("reset_password"),
    userId: z.string().uuid(),
    newPassword: z.string().min(14).max(128),
  }),
  z.object({
    action: z.literal("reset_mfa"),
    userId: z.string().uuid(),
  }),
  z.object({
    action: z.literal("set_active"),
    userId: z.string().uuid(),
    isActive: z.boolean(),
  }),
]);

export async function GET() {
  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }
  if (user.orgRole !== "administrator" && user.orgRole !== "incident_commander") {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  const rows = await db
    .select({
      id: users.id,
      email: users.email,
      displayName: users.displayName,
      orgRole: users.orgRole,
      timezone: users.timezone,
      totpEnabled: users.totpEnabled,
      mustChangePassword: users.mustChangePassword,
      isActive: users.isActive,
      lastLoginAt: users.lastLoginAt,
    })
    .from(users);

  return NextResponse.json({ users: rows }, { headers: { "Cache-Control": "no-store" } });
}

export async function POST(req: Request) {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }
  if (user.orgRole !== "administrator") {
    return NextResponse.json({ error: "Only administrators can create users" }, { status: 403 });
  }

  const body = await req.json().catch(() => null);
  const parsed = createUserSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "Invalid user payload (password must be at least 14 characters).", details: parsed.error.flatten() },
      { status: 400 }
    );
  }

  const passwordHash = await hash(parsed.data.password, {
    memoryCost: 65536,
    timeCost: 3,
    parallelism: 1,
  });

  const [created] = await db
    .insert(users)
    .values({
      email: parsed.data.email.trim().toLowerCase(),
      displayName: parsed.data.displayName.trim(),
      passwordHash,
      orgRole: parsed.data.orgRole,
      timezone: parsed.data.timezone,
      mustChangePassword: true,
    })
    .returning({
      id: users.id,
      email: users.email,
      displayName: users.displayName,
      orgRole: users.orgRole,
      timezone: users.timezone,
    });

  await appendAuditLog({
    actorId: user.id,
    action: "admin.user_created",
    targetType: "user",
    targetId: created!.id,
    payload: { orgRole: created!.orgRole },
  });

  return NextResponse.json({ user: created }, { status: 201 });
}

export async function PATCH(req: Request) {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }
  if (user.orgRole !== "administrator") {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  const body = await req.json().catch(() => null);
  const parsed = patchUserSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid user management payload" }, { status: 400 });
  }

  const [target] = await db
    .select()
    .from(users)
    .where(eq(users.id, parsed.data.userId))
    .limit(1);

  if (!target) {
    return NextResponse.json({ error: "User not found" }, { status: 404 });
  }

  const now = new Date();

  if (parsed.data.action === "reset_mfa") {
    await db.transaction(async (tx) => {
      await tx
        .update(users)
        .set({ totpEnabled: false, updatedAt: now })
        .where(eq(users.id, target.id));

      await tx.delete(totpSecrets).where(eq(totpSecrets.userId, target.id));
      await tx.delete(recoveryCodes).where(eq(recoveryCodes.userId, target.id));
      await tx.delete(webauthnCredentials).where(eq(webauthnCredentials.userId, target.id));
      await tx
        .update(sessions)
        .set({ revokedAt: now, revokeReason: "admin_mfa_reset" })
        .where(and(eq(sessions.userId, target.id), isNull(sessions.revokedAt)));
    });

    await appendAuditLog({
      actorId: user.id,
      action: "admin.user_mfa_reset",
      targetType: "user",
      targetId: target.id,
    });

    return NextResponse.json({ ok: true });
  }

  if (parsed.data.action === "reset_password") {
    const newHash = await hash(parsed.data.newPassword, {
      memoryCost: 65536,
      timeCost: 3,
      parallelism: 1,
    });

    await db.transaction(async (tx) => {
      await tx
        .update(users)
        .set({ passwordHash: newHash, mustChangePassword: true, updatedAt: now })
        .where(eq(users.id, target.id));

      await tx
        .update(sessions)
        .set({ revokedAt: now, revokeReason: "admin_password_reset" })
        .where(and(eq(sessions.userId, target.id), isNull(sessions.revokedAt)));
    });

    await appendAuditLog({
      actorId: user.id,
      action: "admin.user_password_reset",
      targetType: "user",
      targetId: target.id,
    });

    return NextResponse.json({ ok: true });
  }

  // Action: set_active
  const activePayload = parsed.data;
  if (activePayload.action !== "set_active") {
    return NextResponse.json({ error: "Invalid action" }, { status: 400 });
  }
  if (!activePayload.isActive && target.orgRole === "administrator" && target.isActive) {
    const activeAdmins = await db
      .select({ id: users.id })
      .from(users)
      .where(and(eq(users.orgRole, "administrator"), eq(users.isActive, true)));

    if (activeAdmins.length <= 1) {
      return NextResponse.json(
        { error: "Cannot disable the last active administrator." },
        { status: 409 }
      );
    }
  }

  await db.transaction(async (tx) => {
    await tx
      .update(users)
      .set({ isActive: activePayload.isActive, updatedAt: now })
      .where(eq(users.id, target.id));

    if (!activePayload.isActive) {
      await tx
        .update(sessions)
        .set({ revokedAt: now, revokeReason: "account_disabled" })
        .where(and(eq(sessions.userId, target.id), isNull(sessions.revokedAt)));
    }
  });

  await appendAuditLog({
    actorId: user.id,
    action: activePayload.isActive ? "admin.user_enabled" : "admin.user_disabled",
    targetType: "user",
    targetId: target.id,
  });

  return NextResponse.json({ ok: true, isActive: activePayload.isActive });
}
