import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { users } from "@/db/schema";
import { hash } from "@node-rs/argon2";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { appendAuditLog } from "@/lib/audit";

const createUserSchema = z.object({
  email: z.string().email(),
  displayName: z.string().min(2).max(100),
  password: z.string().min(12).max(128),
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
      isActive: users.isActive,
      lastLoginAt: users.lastLoginAt,
    })
    .from(users);

  return NextResponse.json({ users: rows });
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
      { error: "Invalid user payload", details: parsed.error.flatten() },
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
