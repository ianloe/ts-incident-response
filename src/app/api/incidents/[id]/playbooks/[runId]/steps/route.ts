import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { playbookRuns, playbooks, playbookStepResponses } from "@/db/schema";
import { and, eq } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { requireIncidentCapability } from "@/lib/rbac";
import { appendAuditLog } from "@/lib/audit";

const stepPatchSchema = z.object({
  stepId: z.string().min(1),
  status: z.enum(["pending", "completed", "skipped"]),
  skipReason: z.string().optional(),
  dataJson: z.record(z.string(), z.unknown()).default({}),
  expectedVersion: z.number().int().min(0).optional(),
  clientUpdatedAt: z.string().datetime().optional(),
});

export async function PATCH(
  req: Request,
  context: { params: Promise<{ id: string; runId: string }> }
) {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }

  const { id, runId } = await context.params;
  const authz = await requireIncidentCapability(user.id, id, "incident:edit");
  if ("error" in authz) {
    return NextResponse.json(
      { error: authz.error === "not_found" ? "Not found" : "Forbidden" },
      { status: authz.error === "not_found" ? 404 : 403 }
    );
  }

  const body = await req.json().catch(() => null);
  const parsed = stepPatchSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid step update payload" }, { status: 400 });
  }

  const data = parsed.data;
  if (data.status === "skipped" && (!data.skipReason || data.skipReason.trim().length < 3)) {
    return NextResponse.json(
      { error: "Skipping a playbook step requires a mandatory reason." },
      { status: 400 }
    );
  }

  const [runRow] = await db
    .select({ run: playbookRuns, playbook: playbooks })
    .from(playbookRuns)
    .innerJoin(playbooks, eq(playbookRuns.playbookId, playbooks.id))
    .where(and(eq(playbookRuns.id, runId), eq(playbookRuns.incidentId, id)))
    .limit(1);

  if (!runRow) {
    return NextResponse.json({ error: "Playbook run not found" }, { status: 404 });
  }

  const stepDef = runRow.playbook.stepsJson.find((s) => s.id === data.stepId);
  if (!stepDef) {
    return NextResponse.json({ error: "Step not found in pinned playbook version" }, { status: 404 });
  }

  if (data.status === "completed") {
    for (const f of stepDef.fields) {
      if (f.required) {
        const val = data.dataJson[f.key];
        const missing =
          val === undefined || val === null || val === "" || val === false;
        if (missing) {
          return NextResponse.json(
            { error: `Required field "${f.label}" must be completed.` },
            { status: 400 }
          );
        }
      }
    }
  }

  const [existingResp] = await db
    .select()
    .from(playbookStepResponses)
    .where(
      and(
        eq(playbookStepResponses.runId, runId),
        eq(playbookStepResponses.stepId, data.stepId)
      )
    )
    .limit(1);

  if (
    existingResp &&
    data.expectedVersion !== undefined &&
    existingResp.version !== data.expectedVersion
  ) {
    return NextResponse.json(
      { error: "Conflict: step was updated by another responder. Reload to merge." },
      { status: 409 }
    );
  }

  const now = new Date();
  let savedResponse;
  if (existingResp) {
    const [updated] = await db
      .update(playbookStepResponses)
      .set({
        status: data.status,
        skipReason: data.skipReason?.trim() ?? null,
        dataJson: data.dataJson,
        updatedBy: user.id,
        version: existingResp.version + 1,
        clientUpdatedAt: data.clientUpdatedAt ? new Date(data.clientUpdatedAt) : null,
        updatedAt: now,
      })
      .where(
        and(
          eq(playbookStepResponses.id, existingResp.id),
          eq(playbookStepResponses.version, existingResp.version)
        )
      )
      .returning();
    savedResponse = updated;
  } else {
    const [inserted] = await db
      .insert(playbookStepResponses)
      .values({
        runId,
        stepId: data.stepId,
        status: data.status,
        skipReason: data.skipReason?.trim() ?? null,
        dataJson: data.dataJson,
        updatedBy: user.id,
        version: 1,
        clientUpdatedAt: data.clientUpdatedAt ? new Date(data.clientUpdatedAt) : null,
        updatedAt: now,
      })
      .returning();
    savedResponse = inserted;
  }

  // Evaluate decision branches to determine next step
  let nextStepId = runRow.run.currentStepId;
  if (data.status === "completed" || data.status === "skipped") {
    const matchedBranch = stepDef.branches?.find(
      (b) => String(data.dataJson[b.whenField] ?? "") === b.equals
    );
    if (matchedBranch) {
      nextStepId = matchedBranch.nextStepId;
    } else {
      const idx = runRow.playbook.stepsJson.findIndex((s) => s.id === data.stepId);
      const next = runRow.playbook.stepsJson[idx + 1];
      if (next) nextStepId = next.id;
    }
    await db
      .update(playbookRuns)
      .set({ currentStepId: nextStepId, updatedAt: now })
      .where(eq(playbookRuns.id, runId));
  }

  await appendAuditLog({
    incidentId: id,
    actorId: user.id,
    action: `playbook.step_${data.status}`,
    targetType: "playbook_step",
    targetId: `${runId}:${data.stepId}`,
    payload: { status: data.status, skipReason: data.skipReason ?? null },
  });

  return NextResponse.json({ response: savedResponse, nextStepId });
}
