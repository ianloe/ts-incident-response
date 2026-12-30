import { NextResponse } from "next/server";
import { db } from "@/db";
import { evidenceItems } from "@/db/schema";
import { eq } from "drizzle-orm";
import { getCurrentUser } from "@/lib/auth";
import { requireIncidentCapability } from "@/lib/rbac";
import QRCode from "qrcode";

export async function GET(
  _req: Request,
  context: { params: Promise<{ evidenceId: string }> }
) {
  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }

  const { evidenceId } = await context.params;
  const [item] = await db
    .select()
    .from(evidenceItems)
    .where(eq(evidenceItems.id, evidenceId))
    .limit(1);

  if (!item) {
    return NextResponse.json({ error: "Not found" }, { status: 404 });
  }

  const authz = await requireIncidentCapability(user.id, item.incidentId, "incident:view");
  if ("error" in authz) {
    return NextResponse.json(
      { error: authz.error === "not_found" ? "Not found" : "Forbidden" },
      { status: authz.error === "not_found" ? 404 : 403 }
    );
  }

  const payload = JSON.stringify({
    tag: item.tagNumber,
    incident: authz.incident.referenceCode,
    tlp: item.tlpLevel,
    id: item.id,
  });

  const svg = await QRCode.toString(payload, { type: "svg", margin: 1, width: 220 });

  return new NextResponse(svg, {
    status: 200,
    headers: {
      "Content-Type": "image/svg+xml",
      "X-Content-Type-Options": "nosniff",
      "Cache-Control": "no-store",
    },
  });
}
