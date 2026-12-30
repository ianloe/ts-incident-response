import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { postIncidentReviews } from "@/db/schema";
import { eq } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { requireIncidentCapability } from "@/lib/rbac";
import { appendAuditLog } from "@/lib/audit";

const pirSchema = z.object({
  rootCause: z.string().max(4000).default(""),
  lessonsLearned: z.string().max(4000).default(""),
  recommendations: z.string().max(4000).default(""),
  correctiveActionsJson: z
    .array(
      z.object({
        id: z.string(),
        title: z.string(),
        owner: z.string(),
        dueDate: z.string(),
        status: z.string(),
      })
    )
    .default([]),
});

export async function GET(
  _req: Request,
  context: { params: Promise<{ id: string }> }
) {
  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }

  const { id } = await context.params;
  const authz = await requireIncidentCapability(user.id, id, "incident:view");
  if ("error" in authz) {
    return NextResponse.json(
      { error: authz.error === "not_found" ? "Not found" : "Forbidden" },
      { status: authz.error === "not_found" ? 404 : 403 }
    );
  }

  const [pir] = await db
    .select()
    .from(postIncidentReviews)
    .where(eq(postIncidentReviews.incidentId, id))
    .limit(1);

  return NextResponse.json({ pir: pir ?? null });
}

export async function PUT(
  req: Request,
  context: { params: Promise<{ id: string }> }
) {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }

  const { id } = await context.params;
  const authz = await requireIncidentCapability(user.id, id, "incident:edit");
  if ("error" in authz) {
    return NextResponse.json(
      { error: authz.error === "not_found" ? "Not found" : "Forbidden" },
      { status: authz.error === "not_found" ? 404 : 403 }
    );
  }

  const body = await req.json().catch(() => null);
  const parsed = pirSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid post-incident review payload" }, { status: 400 });
  }

  const [saved] = await db
    .insert(postIncidentReviews)
    .values({
      incidentId: id,
      rootCause: parsed.data.rootCause,
      lessonsLearned: parsed.data.lessonsLearned,
      recommendations: parsed.data.recommendations,
      correctiveActionsJson: parsed.data.correctiveActionsJson,
      updatedBy: user.id,
    })
    .onConflictDoUpdate({
      target: postIncidentReviews.incidentId,
      set: {
        rootCause: parsed.data.rootCause,
        lessonsLearned: parsed.data.lessonsLearned,
        recommendations: parsed.data.recommendations,
        correctiveActionsJson: parsed.data.correctiveActionsJson,
        updatedBy: user.id,
        updatedAt: new Date(),
      },
    })
    .returning();

  await appendAuditLog({
    incidentId: id,
    actorId: user.id,
    action: "pir.updated",
    targetType: "post_incident_review",
    targetId: saved!.id,
  });

  return NextResponse.json({ pir: saved });
}
