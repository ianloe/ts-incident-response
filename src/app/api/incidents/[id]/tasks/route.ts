import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { tasks, users } from "@/db/schema";
import { and, desc, eq } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { requireIncidentCapability } from "@/lib/rbac";
import { appendAuditLog } from "@/lib/audit";

const createTaskSchema = z.object({
  title: z.string().min(2).max(200),
  description: z.string().max(2000).default(""),
  assigneeId: z.string().uuid().optional(),
  dueAt: z.string().datetime().optional(),
});

const patchTaskSchema = z.object({
  taskId: z.string().uuid(),
  version: z.number().int().positive(),
  status: z.enum(["open", "in_progress", "done", "blocked"]).optional(),
  assigneeId: z.string().uuid().nullable().optional(),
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

  const rows = await db
    .select({
      id: tasks.id,
      title: tasks.title,
      description: tasks.description,
      status: tasks.status,
      dueAt: tasks.dueAt,
      assigneeId: tasks.assigneeId,
      assigneeName: users.displayName,
      version: tasks.version,
      createdAt: tasks.createdAt,
    })
    .from(tasks)
    .leftJoin(users, eq(tasks.assigneeId, users.id))
    .where(eq(tasks.incidentId, id))
    .orderBy(desc(tasks.createdAt));

  return NextResponse.json({ tasks: rows });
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
  const parsed = createTaskSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid task payload" }, { status: 400 });
  }

  const [created] = await db
    .insert(tasks)
    .values({
      incidentId: id,
      title: parsed.data.title.trim(),
      description: parsed.data.description.trim(),
      assigneeId: parsed.data.assigneeId ?? null,
      dueAt: parsed.data.dueAt ? new Date(parsed.data.dueAt) : null,
      createdBy: user.id,
    })
    .returning();

  await appendAuditLog({
    incidentId: id,
    actorId: user.id,
    action: "task.created",
    targetType: "task",
    targetId: created!.id,
    payload: { title: created!.title },
  });

  return NextResponse.json({ task: created }, { status: 201 });
}

export async function PATCH(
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
  const parsed = patchTaskSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid task update" }, { status: 400 });
  }

  const updates: Partial<typeof tasks.$inferInsert> = {
    version: parsed.data.version + 1,
    updatedAt: new Date(),
  };
  if (parsed.data.status !== undefined) updates.status = parsed.data.status;
  if (parsed.data.assigneeId !== undefined) updates.assigneeId = parsed.data.assigneeId;

  const [updated] = await db
    .update(tasks)
    .set(updates)
    .where(
      and(
        eq(tasks.id, parsed.data.taskId),
        eq(tasks.incidentId, id),
        eq(tasks.version, parsed.data.version)
      )
    )
    .returning();

  if (!updated) {
    return NextResponse.json(
      { error: "Conflict: task was updated by another responder." },
      { status: 409 }
    );
  }

  await appendAuditLog({
    incidentId: id,
    actorId: user.id,
    action: "task.updated",
    targetType: "task",
    targetId: updated.id,
    payload: { status: updated.status },
  });

  return NextResponse.json({ task: updated });
}
