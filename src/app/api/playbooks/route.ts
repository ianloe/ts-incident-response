import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { playbooks } from "@/db/schema";
import { desc, eq } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { appendAuditLog } from "@/lib/audit";

const stepSchema = z.object({
  id: z.string().min(1),
  title: z.string().min(2),
  canonicalPhase: z.enum([
    "preparation",
    "detection",
    "containment",
    "eradication",
    "recovery",
    "lessons",
  ]),
  volatilityOrder: z.number().int().optional(),
  destructiveWarning: z.string().optional(),
  plainHelp: z.string().min(1),
  whyItMatters: z.string().min(1),
  fields: z.array(
    z.object({
      key: z.string().min(1),
      label: z.string().min(1),
      type: z.enum(["text", "textarea", "select", "checkbox"]),
      required: z.boolean(),
      options: z.array(z.string()).optional(),
    })
  ),
  branches: z
    .array(
      z.object({
        whenField: z.string(),
        equals: z.string(),
        nextStepId: z.string(),
      })
    )
    .optional(),
});

const createPlaybookSchema = z.object({
  slug: z.string().min(2).max(80).regex(/^[a-z0-9-]+$/),
  title: z.string().min(3).max(150),
  incidentType: z.string().min(2).max(80),
  description: z.string().min(3).max(1000),
  stepsJson: z.array(stepSchema).min(1),
});

export async function GET() {
  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }

  const all = await db
    .select()
    .from(playbooks)
    .where(eq(playbooks.isPublished, true))
    .orderBy(desc(playbooks.version));

  // Return latest published version per slug
  const latestBySlug = new Map<string, typeof all[number]>();
  for (const pb of all) {
    if (!latestBySlug.has(pb.slug)) {
      latestBySlug.set(pb.slug, pb);
    }
  }

  return NextResponse.json({ playbooks: Array.from(latestBySlug.values()) });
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
    return NextResponse.json(
      { error: "Only administrators may publish playbook versions" },
      { status: 403 }
    );
  }

  const body = await req.json().catch(() => null);
  const parsed = createPlaybookSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "Invalid playbook definition", details: parsed.error.flatten() },
      { status: 400 }
    );
  }

  const existing = await db
    .select({ version: playbooks.version })
    .from(playbooks)
    .where(eq(playbooks.slug, parsed.data.slug))
    .orderBy(desc(playbooks.version))
    .limit(1);

  const nextVersion = (existing[0]?.version ?? 0) + 1;

  const [created] = await db
    .insert(playbooks)
    .values({
      slug: parsed.data.slug,
      version: nextVersion,
      title: parsed.data.title,
      incidentType: parsed.data.incidentType,
      description: parsed.data.description,
      stepsJson: parsed.data.stepsJson,
      isPublished: true,
      createdBy: user.id,
    })
    .returning();

  await appendAuditLog({
    actorId: user.id,
    action: "playbook.published",
    targetType: "playbook",
    targetId: created!.id,
    payload: { slug: created!.slug, version: created!.version },
  });

  return NextResponse.json({ playbook: created }, { status: 201 });
}
