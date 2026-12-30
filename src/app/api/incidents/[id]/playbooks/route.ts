import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { playbookRuns, playbooks, playbookStepResponses } from "@/db/schema";
import { desc, eq, inArray } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { requireIncidentCapability } from "@/lib/rbac";
import { appendAuditLog } from "@/lib/audit";

const startRunSchema = z.object({
  playbookId: z.string().uuid(),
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

  const runs = await db
    .select({
      run: playbookRuns,
      playbook: playbooks,
    })
    .from(playbookRuns)
    .innerJoin(playbooks, eq(playbookRuns.playbookId, playbooks.id))
    .where(eq(playbookRuns.incidentId, id))
    .orderBy(desc(playbookRuns.createdAt));

  const runIds = runs.map((r) => r.run.id);
  const responses =
    runIds.length > 0
      ? await db
          .select()
          .from(playbookStepResponses)
          .where(inArray(playbookStepResponses.runId, runIds))
      : [];

  return NextResponse.json({
    runs: runs.map((r) => ({
      ...r.run,
      playbook: r.playbook,
      responses: responses.filter((resp) => resp.runId === r.run.id),
    })),
  });
}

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
  const parsed = startRunSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "playbookId required" }, { status: 400 });
  }

  const [pb] = await db
    .select()
    .from(playbooks)
    .where(eq(playbooks.id, parsed.data.playbookId))
    .limit(1);

  if (!pb || pb.stepsJson.length === 0) {
    return NextResponse.json({ error: "Playbook not found" }, { status: 404 });
  }

  const [run] = await db
    .insert(playbookRuns)
    .values({
      incidentId: id,
      playbookId: pb.id,
      playbookVersion: pb.version,
      currentStepId: pb.stepsJson[0]!.id,
      startedBy: user.id,
    })
    .returning();

  await appendAuditLog({
    incidentId: id,
    actorId: user.id,
    action: "playbook.started",
    targetType: "playbook_run",
    targetId: run!.id,
    payload: { slug: pb.slug, pinnedVersion: pb.version },
  });

  return NextResponse.json({ run, playbook: pb }, { status: 201 });
}
