import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { frameworks, incidents } from "@/db/schema";
import { eq } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { requireIncidentCapability } from "@/lib/rbac";
import { appendAuditLog } from "@/lib/audit";

const switchSchema = z.object({
  frameworkCode: z.string().min(2),
});

export async function POST(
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
  const parsed = switchSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "frameworkCode required" }, { status: 400 });
  }

  const [targetFw] = await db
    .select()
    .from(frameworks)
    .where(eq(frameworks.code, parsed.data.frameworkCode))
    .limit(1);

  if (!targetFw) {
    return NextResponse.json({ error: "Framework not found" }, { status: 404 });
  }

  // Map current phase via canonical internal taxonomy so no data is lost
  let canonical = "preparation";
  if (authz.incident.frameworkId) {
    const [oldFw] = await db
      .select()
      .from(frameworks)
      .where(eq(frameworks.id, authz.incident.frameworkId))
      .limit(1);
    const oldPhase = oldFw?.phasesJson.find(
      (p) => p.key === authz.incident.currentPhase
    );
    if (oldPhase) canonical = oldPhase.canonicalPhase;
  }

  const mappedPhase =
    targetFw.phasesJson.find((p) => p.canonicalPhase === canonical) ??
    targetFw.phasesJson[0];

  const [updated] = await db
    .update(incidents)
    .set({
      frameworkId: targetFw.id,
      currentPhase: mappedPhase?.key ?? authz.incident.currentPhase,
      version: authz.incident.version + 1,
      updatedAt: new Date(),
    })
    .where(eq(incidents.id, id))
    .returning();

  await appendAuditLog({
    incidentId: id,
    actorId: user.id,
    action: "incident.framework_switched",
    targetType: "incident",
    targetId: id,
    payload: {
      frameworkCode: targetFw.code,
      mappedPhase: updated!.currentPhase,
      canonicalPhase: canonical,
    },
  });

  return NextResponse.json({ incident: updated, framework: targetFw });
}
