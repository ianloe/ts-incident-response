import { NextResponse } from "next/server";
import { db } from "@/db";
import { custodyEvents, evidenceDerivedObjects, evidenceItems } from "@/db/schema";
import { eq } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { requireIncidentCapability } from "@/lib/rbac";
import { sha256Hex } from "@/lib/crypto";
import { putLockedEvidenceObject } from "@/lib/s3";
import { scanBufferWithClamAv } from "@/lib/malware-scan";
import { appendAuditLog } from "@/lib/audit";
import crypto from "node:crypto";

const MAX_UPLOAD_BYTES = Number(process.env.MAX_EVIDENCE_UPLOAD_BYTES ?? 100 * 1024 * 1024);

export async function POST(
  req: Request,
  context: { params: Promise<{ evidenceId: string }> }
) {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }

  const { evidenceId } = await context.params;
  const [parent] = await db
    .select()
    .from(evidenceItems)
    .where(eq(evidenceItems.id, evidenceId))
    .limit(1);

  if (!parent) {
    return NextResponse.json({ error: "Not found" }, { status: 404 });
  }

  const authz = await requireIncidentCapability(user.id, parent.incidentId, "evidence:collect");
  if ("error" in authz) {
    return NextResponse.json(
      { error: authz.error === "not_found" ? "Not found" : "Forbidden" },
      { status: authz.error === "not_found" ? 404 : 403 }
    );
  }

  const contentLengthHeader = req.headers.get("content-length");
  if (contentLengthHeader !== null) {
    const contentLength = Number(contentLengthHeader);
    if (!Number.isFinite(contentLength) || contentLength > MAX_UPLOAD_BYTES) {
      return NextResponse.json(
        { error: `Derived upload exceeds maximum size (${MAX_UPLOAD_BYTES} bytes).` },
        { status: 413 }
      );
    }
  }

  const form = await req.formData();
  const kindRaw = String(form.get("kind") ?? "preview");
  const kind =
    kindRaw === "redacted" || kindRaw === "annotation" ? kindRaw : "preview";
  const description = String(form.get("description") ?? "").trim();
  const sha256Client = form.get("sha256Client")
    ? String(form.get("sha256Client")).trim().toLowerCase()
    : null;
  const file = form.get("file");

  if (!(file instanceof File)) {
    return NextResponse.json({ error: "Derived file upload required" }, { status: 400 });
  }
  if (file.size > MAX_UPLOAD_BYTES) {
    return NextResponse.json(
      { error: `Derived upload exceeds maximum size (${MAX_UPLOAD_BYTES} bytes).` },
      { status: 413 }
    );
  }

  const buf = Buffer.from(await file.arrayBuffer());
  const digest = sha256Hex(buf);
  if (sha256Client && sha256Client !== digest) {
    return NextResponse.json(
      { error: "SHA-256 mismatch on derived file upload." },
      { status: 400 }
    );
  }

  const scan = await scanBufferWithClamAv(buf);
  if (scan.status === "infected") {
    await appendAuditLog({
      incidentId: parent.incidentId,
      actorId: user.id,
      action: "evidence.derived_malware_rejected",
      targetType: "evidence",
      targetId: parent.id,
      payload: { detail: scan.detail, sha256: digest },
    });
    return NextResponse.json(
      { error: `Derived file rejected by malware scanner: ${scan.detail}` },
      { status: 422 }
    );
  }
  const bucket = process.env.S3_BUCKET_EVIDENCE ?? "ir-evidence";
  const objectKey = `incidents/${parent.incidentId}/derived/${parent.id}/${crypto.randomUUID()}`;

  const putRes = await putLockedEvidenceObject({
    bucket,
    key: objectKey,
    body: buf,
    contentType: file.type || "application/octet-stream",
    retainUntil: parent.retainUntil ?? new Date(Date.now() + 2555 * 86_400_000),
    legalHold: parent.legalHold,
  });

  const [derived] = await db
    .insert(evidenceDerivedObjects)
    .values({
      parentEvidenceId: parent.id,
      kind,
      description,
      objectKey,
      objectVersionId: putRes.versionId,
      mimeType: file.type || "application/octet-stream",
      byteSize: buf.length,
      sha256: digest,
      createdBy: user.id,
    })
    .returning();

  await db.insert(custodyEvents).values({
    evidenceId: parent.id,
    action: "analyse",
    actorId: user.id,
    purpose: `Created derived ${kind} object: ${description || file.name}`,
    sha256AtEvent: parent.sha256Server,
  });

  await appendAuditLog({
    incidentId: parent.incidentId,
    actorId: user.id,
    action: "evidence.derived_created",
    targetType: "evidence_derived",
    targetId: derived!.id,
    payload: { parentEvidenceId: parent.id, kind, sha256: digest },
  });

  return NextResponse.json({ derived }, { status: 201 });
}
