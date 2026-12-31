import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { frameworks } from "@/db/schema";
import { asc } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { appendAuditLog } from "@/lib/audit";

const phaseSchema = z.object({
  key: z.string().min(1),
  label: z.string().min(1),
  canonicalPhase: z.enum([
    "preparation",
    "detection",
    "containment",
    "eradication",
    "recovery",
    "lessons",
  ]),
  order: z.number().int().min(1),
});

const upsertFrameworkSchema = z.object({
  code: z.string().min(2).max(60).regex(/^[a-z0-9_]+$/),
  name: z.string().min(2).max(150),
  description: z.string().min(3).max(1000),
  phasesJson: z.array(phaseSchema).min(1),
  isDefault: z.boolean().default(false),
});

export async function GET() {
  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }

  const rows = await db.select().from(frameworks).orderBy(asc(frameworks.name));
  return NextResponse.json({ frameworks: rows });
}

export async function POST(req: Request) {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const user = await getCurrentUser();
  if (!user || user.orgRole !== "administrator") {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  const body = await req.json().catch(() => null);
  const parsed = upsertFrameworkSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "Invalid framework payload", details: parsed.error.flatten() },
      { status: 400 }
    );
  }

  if (parsed.data.isDefault) {
    await db.update(frameworks).set({ isDefault: false });
  }

  const [saved] = await db
    .insert(frameworks)
    .values({
      code: parsed.data.code,
      name: parsed.data.name.trim(),
      description: parsed.data.description.trim(),
      phasesJson: parsed.data.phasesJson,
      isDefault: parsed.data.isDefault,
    })
    .onConflictDoUpdate({
      target: frameworks.code,
      set: {
        name: parsed.data.name.trim(),
        description: parsed.data.description.trim(),
        phasesJson: parsed.data.phasesJson,
        isDefault: parsed.data.isDefault,
      },
    })
    .returning();

  await appendAuditLog({
    actorId: user.id,
    action: "admin.framework_saved",
    targetType: "framework",
    targetId: saved!.id,
    payload: { code: saved!.code, isDefault: saved!.isDefault },
  });

  return NextResponse.json({ framework: saved }, { status: 201 });
}
