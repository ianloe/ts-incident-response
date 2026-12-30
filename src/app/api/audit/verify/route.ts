import { NextResponse } from "next/server";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { publishAuditCheckpoint, verifyAuditChain } from "@/lib/audit";

export async function POST(req: Request) {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }

  if (
    user.orgRole !== "administrator" &&
    user.orgRole !== "evidence_custodian" &&
    user.orgRole !== "incident_commander" &&
    user.orgRole !== "legal_privacy"
  ) {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  const body = await req.json().catch(() => ({}));
  const verification = await verifyAuditChain();
  const checkpoint =
    body?.publishCheckpoint && verification.valid ? await publishAuditCheckpoint() : null;

  return NextResponse.json({
    verification,
    checkpoint,
    verifiedAtUtc: new Date().toISOString(),
  });
}
