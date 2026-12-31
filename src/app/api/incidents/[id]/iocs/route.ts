import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { iocs } from "@/db/schema";
import { desc, eq } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { isTlpBlockedForRole, requireIncidentCapability } from "@/lib/rbac";
import { buildIocCsv, buildStix21Bundle, defangIoc } from "@/lib/ioc";
import { appendAuditLog } from "@/lib/audit";

const iocSchema = z.object({
  type: z.enum(["ipv4", "domain", "url", "sha256", "email", "account"]),
  value: z.string().min(2).max(500),
  tlpLevel: z
    .enum(["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"])
    .default("TLP:AMBER"),
  confidence: z.number().int().min(0).max(100).default(75),
  notes: z.string().max(1000).default(""),
});

export async function GET(
  req: Request,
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

  const rawRows = await db
    .select()
    .from(iocs)
    .where(eq(iocs.incidentId, id))
    .orderBy(desc(iocs.createdAt));

  const rows = rawRows.filter((r) => !isTlpBlockedForRole(authz.effectiveRole, r.tlpLevel));

  const format = new URL(req.url).searchParams.get("format");
  if (format === "csv") {
    return new NextResponse(buildIocCsv(rows), {
      status: 200,
      headers: {
        "Content-Type": "text/csv; charset=utf-8",
        "Content-Disposition": `attachment; filename="${authz.incident.referenceCode}-iocs.csv"`,
      },
    });
  }
  if (format === "stix") {
    return new NextResponse(
      JSON.stringify(buildStix21Bundle(authz.incident.referenceCode, rows), null, 2),
      {
        status: 200,
        headers: {
          "Content-Type": "application/stix+json; charset=utf-8",
          "Content-Disposition": `attachment; filename="${authz.incident.referenceCode}-stix21.json"`,
        },
      }
    );
  }

  return NextResponse.json({ iocs: rows });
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
  const parsed = iocSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid IOC payload" }, { status: 400 });
  }

  const defangedValue = defangIoc(parsed.data.type, parsed.data.value);
  const [created] = await db
    .insert(iocs)
    .values({
      incidentId: id,
      type: parsed.data.type,
      value: parsed.data.value.trim(),
      defangedValue,
      tlpLevel: parsed.data.tlpLevel,
      confidence: parsed.data.confidence,
      notes: parsed.data.notes.trim(),
      createdBy: user.id,
    })
    .returning();

  await appendAuditLog({
    incidentId: id,
    actorId: user.id,
    action: "ioc.added",
    targetType: "ioc",
    targetId: created!.id,
    payload: { type: created!.type, defangedValue },
  });

  return NextResponse.json({ ioc: created }, { status: 201 });
}
