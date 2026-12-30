import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { affectedAssets } from "@/db/schema";
import { and, desc, eq } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { requireIncidentCapability } from "@/lib/rbac";
import { appendAuditLog } from "@/lib/audit";

const createAssetSchema = z.object({
  assetName: z.string().min(2).max(200),
  assetType: z.enum(["host", "account", "cloud_tenant", "application", "device"]),
  containmentStatus: z
    .enum(["identified", "isolating", "contained", "eradicated", "recovered"])
    .default("identified"),
  owner: z.string().max(150).default(""),
  notes: z.string().max(1000).default(""),
});

const patchAssetSchema = z.object({
  assetId: z.string().uuid(),
  version: z.number().int().positive(),
  containmentStatus: z.enum([
    "identified",
    "isolating",
    "contained",
    "eradicated",
    "recovered",
  ]),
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
    .select()
    .from(affectedAssets)
    .where(eq(affectedAssets.incidentId, id))
    .orderBy(desc(affectedAssets.updatedAt));

  return NextResponse.json({ assets: rows });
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
  const parsed = createAssetSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid asset payload" }, { status: 400 });
  }

  const [created] = await db
    .insert(affectedAssets)
    .values({
      incidentId: id,
      assetName: parsed.data.assetName.trim(),
      assetType: parsed.data.assetType,
      containmentStatus: parsed.data.containmentStatus,
      owner: parsed.data.owner.trim(),
      notes: parsed.data.notes.trim(),
    })
    .returning();

  await appendAuditLog({
    incidentId: id,
    actorId: user.id,
    action: "asset.registered",
    targetType: "affected_asset",
    targetId: created!.id,
    payload: { assetName: created!.assetName, status: created!.containmentStatus },
  });

  return NextResponse.json({ asset: created }, { status: 201 });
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
  const parsed = patchAssetSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid asset update" }, { status: 400 });
  }

  const [updated] = await db
    .update(affectedAssets)
    .set({
      containmentStatus: parsed.data.containmentStatus,
      version: parsed.data.version + 1,
      updatedAt: new Date(),
    })
    .where(
      and(
        eq(affectedAssets.id, parsed.data.assetId),
        eq(affectedAssets.incidentId, id),
        eq(affectedAssets.version, parsed.data.version)
      )
    )
    .returning();

  if (!updated) {
    return NextResponse.json(
      { error: "Conflict: asset status was modified by another responder." },
      { status: 409 }
    );
  }

  await appendAuditLog({
    incidentId: id,
    actorId: user.id,
    action: "asset.containment_updated",
    targetType: "affected_asset",
    targetId: updated.id,
    payload: { containmentStatus: updated.containmentStatus },
  });

  return NextResponse.json({ asset: updated });
}
