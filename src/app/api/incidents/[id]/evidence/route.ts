import { NextResponse } from "next/server";
import { db } from "@/db";
import {
  custodyEvents,
  custodyTransferRequests,
  evidenceDerivedObjects,
  evidenceDisposalRequests,
  evidenceItems,
  evidenceScanResults,
  users,
} from "@/db/schema";
import { desc, eq, inArray } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { isTlpBlockedForRole, requireIncidentCapability } from "@/lib/rbac";
import { sha256Hex } from "@/lib/crypto";
import { appendAuditLog } from "@/lib/audit";
import { putLockedEvidenceObject } from "@/lib/s3";
import { scanBufferWithClamAv } from "@/lib/malware-scan";
import crypto from "node:crypto";

const CLOCK_DRIFT_THRESHOLD_MS = 5000;

function getMaxUploadBytes(): number {
  return Number(process.env.MAX_EVIDENCE_UPLOAD_BYTES ?? 100 * 1024 * 1024);
}

async function readBoundedRequest(
  req: Request,
  maxBytes: number
): Promise<{ req: Request } | { tooLarge: true } | { invalidBody: true }> {
  if (!req.body) return { req };
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          return { tooLarge: true };
        }
        chunks.push(value);
      }
    }
  } catch {
    await reader.cancel().catch(() => {});
    if (total > maxBytes) {
      return { tooLarge: true };
    }
    return { invalidBody: true };
  }
  const combined = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    combined.set(c, offset);
    offset += c.byteLength;
  }
  const headers = new Headers(req.headers);
  headers.delete("transfer-encoding");
  headers.delete("content-length");
  return {
    req: new Request(req.url, {
      method: req.method,
      headers,
      body: combined,
    }),
  };
}

async function readStreamWithLimit(
  file: File,
  maxBytes: number
): Promise<{ buffer: Buffer; sha256: string } | { tooLarge: true }> {
  if (file.size > maxBytes) {
    return { tooLarge: true };
  }
  const reader = file.stream().getReader();
  const hasher = crypto.createHash("sha256");
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        return { tooLarge: true };
      }
      hasher.update(value);
      chunks.push(value);
    }
  }
  return { buffer: Buffer.concat(chunks, total), sha256: hasher.digest("hex") };
}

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

  const rawItems = await db
    .select()
    .from(evidenceItems)
    .where(eq(evidenceItems.incidentId, id))
    .orderBy(desc(evidenceItems.createdAt));

  const items = rawItems.filter((i) => !isTlpBlockedForRole(authz.effectiveRole, i.tlpLevel));

  const itemIds = items.map((i) => i.id);
  const derived =
    itemIds.length > 0
      ? await db
          .select()
          .from(evidenceDerivedObjects)
          .where(inArray(evidenceDerivedObjects.parentEvidenceId, itemIds))
      : [];

  const custody =
    itemIds.length > 0
      ? await db
          .select({
            id: custodyEvents.id,
            evidenceId: custodyEvents.evidenceId,
            action: custodyEvents.action,
            actorId: custodyEvents.actorId,
            actorName: users.displayName,
            recipientId: custodyEvents.recipientId,
            recipientReauthAt: custodyEvents.recipientReauthAt,
            purpose: custodyEvents.purpose,
            sha256AtEvent: custodyEvents.sha256AtEvent,
            occurredAt: custodyEvents.occurredAt,
          })
          .from(custodyEvents)
          .innerJoin(users, eq(custodyEvents.actorId, users.id))
          .where(inArray(custodyEvents.evidenceId, itemIds))
          .orderBy(desc(custodyEvents.occurredAt))
      : [];

  const disposals =
    itemIds.length > 0
      ? await db
          .select()
          .from(evidenceDisposalRequests)
          .where(inArray(evidenceDisposalRequests.evidenceId, itemIds))
      : [];

  const transferRequests =
    itemIds.length > 0
      ? await db
          .select()
          .from(custodyTransferRequests)
          .where(inArray(custodyTransferRequests.evidenceId, itemIds))
          .orderBy(desc(custodyTransferRequests.createdAt))
      : [];

  const latestScanByEvidence = new Map<string, string>();
  if (itemIds.length > 0) {
    const scanRows = await db
      .select()
      .from(evidenceScanResults)
      .where(inArray(evidenceScanResults.evidenceId, itemIds))
      .orderBy(desc(evidenceScanResults.scannedAt));
    for (const s of scanRows) {
      if (!latestScanByEvidence.has(s.evidenceId)) {
        latestScanByEvidence.set(s.evidenceId, s.scanStatus);
      }
    }
  }

  return NextResponse.json({
    items: items.map((i) => ({
      ...i,
      scanStatus: latestScanByEvidence.get(i.id) ?? i.scanStatus,
    })),
    derived,
    custody,
    disposals,
    transferRequests,
    iso27037Notice:
      "Evidence handling aligns with ISO/IEC 27037 principles. This tool supports, but does not by itself guarantee, legal admissibility.",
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
  const authz = await requireIncidentCapability(user.id, id, "evidence:collect");
  if ("error" in authz) {
    return NextResponse.json(
      { error: authz.error === "not_found" ? "Not found" : "Forbidden" },
      { status: authz.error === "not_found" ? 404 : 403 }
    );
  }

  const maxUploadBytes = getMaxUploadBytes();
  const contentLengthHeader = req.headers.get("content-length");
  if (contentLengthHeader !== null) {
    const contentLength = Number(contentLengthHeader);
    if (!Number.isFinite(contentLength) || contentLength > maxUploadBytes) {
      return NextResponse.json(
        { error: `Upload exceeds maximum allowed size (${maxUploadBytes} bytes).` },
        { status: 413 }
      );
    }
  }

  const bounded = await readBoundedRequest(req, maxUploadBytes);
  if ("tooLarge" in bounded) {
    return NextResponse.json(
      { error: `Upload exceeds maximum allowed size (${maxUploadBytes} bytes).` },
      { status: 413 }
    );
  }
  if ("invalidBody" in bounded) {
    return NextResponse.json(
      { error: "Upload stream interrupted or unreadable." },
      { status: 400 }
    );
  }
  req = bounded.req;

  const contentType = req.headers.get("content-type") ?? "";
  const serverNow = new Date();

  let type: "digital" | "physical" = "digital";
  let title = "";
  let what = "";
  let sourceSystem = "";
  let whereLocation = "";
  let howCollected = "";
  let toolUsed = "";
  let clientTimezone = user.timezone;
  let collectedAtClient = serverNow;
  let sha256Client: string | null = null;
  let retentionDays = 2555; // ~7 years default
  let legalHold = false;
  let fileBuffer: Buffer | null = null;
  let originalFilename: string | null = null;
  let mimeType: string | null = null;
  let metadataJson: Record<string, unknown> = {};
  let isOfflineQueued = false;
  let clientMutationId: string | null = null;

  if (contentType.includes("multipart/form-data")) {
    let form: FormData;
    try {
      form = await req.formData();
    } catch {
      return NextResponse.json(
        { error: "Invalid multipart form data." },
        { status: 400 }
      );
    }
    type = form.get("type") === "physical" ? "physical" : "digital";
    title = String(form.get("title") ?? "").trim();
    what = String(form.get("what") ?? "").trim();
    sourceSystem = String(form.get("sourceSystem") ?? "").trim();
    whereLocation = String(form.get("whereLocation") ?? "").trim();
    howCollected = String(form.get("howCollected") ?? "").trim();
    toolUsed = String(form.get("toolUsed") ?? "").trim();
    clientTimezone = String(form.get("clientTimezone") ?? user.timezone);
    const clientIso = String(form.get("collectedAtClient") ?? "");
    if (clientIso) collectedAtClient = new Date(clientIso);
    sha256Client = form.get("sha256Client") ? String(form.get("sha256Client")).toLowerCase() : null;
    retentionDays = Number(form.get("retentionDays") ?? "2555");
    legalHold = form.get("legalHold") === "true";
    isOfflineQueued = form.get("isOfflineQueued") === "true";
    clientMutationId = form.get("clientMutationId") ? String(form.get("clientMutationId")) : null;

    const metaRaw = form.get("metadataJson");
    if (typeof metaRaw === "string" && metaRaw.trim()) {
      try {
        metadataJson = JSON.parse(metaRaw);
      } catch {
        metadataJson = {};
      }
    }

    const file = form.get("file");
    if (file instanceof File) {
      originalFilename = file.name;
      mimeType = file.type || "application/octet-stream";
      const streamed = await readStreamWithLimit(file, maxUploadBytes);
      if ("tooLarge" in streamed) {
        return NextResponse.json(
          { error: `Upload exceeds maximum allowed size (${maxUploadBytes} bytes).` },
          { status: 413 }
        );
      }
      fileBuffer = streamed.buffer;
      metadataJson = {
        ...metadataJson,
        originalLastModifiedMs: file.lastModified,
        originalSize: file.size,
      };
    }
  } else {
    const body = await req.json().catch(() => null);
    if (!body) {
      return NextResponse.json({ error: "Invalid request body" }, { status: 400 });
    }
    type = body.type === "physical" ? "physical" : "digital";
    title = String(body.title ?? "").trim();
    what = String(body.what ?? "").trim();
    sourceSystem = String(body.sourceSystem ?? "").trim();
    whereLocation = String(body.whereLocation ?? "").trim();
    howCollected = String(body.howCollected ?? "").trim();
    toolUsed = String(body.toolUsed ?? "").trim();
    clientTimezone = String(body.clientTimezone ?? user.timezone);
    if (body.collectedAtClient) collectedAtClient = new Date(body.collectedAtClient);
    retentionDays = Number(body.retentionDays ?? 2555);
    legalHold = Boolean(body.legalHold);
    metadataJson = typeof body.metadataJson === "object" && body.metadataJson ? body.metadataJson : {};
  }

  if (Number.isNaN(collectedAtClient.getTime())) {
    return NextResponse.json({ error: "Invalid collectedAtClient date." }, { status: 400 });
  }

  if (!Number.isInteger(retentionDays) || retentionDays < 1 || retentionDays > 3650) {
    return NextResponse.json(
      { error: "Retention must be an integer between 1 and 3650 days." },
      { status: 400 }
    );
  }

  if (!title || !what || !sourceSystem || !whereLocation || !howCollected || !toolUsed) {
    return NextResponse.json(
      {
        error:
          "All chain-of-custody fields are required: title, what, sourceSystem, whereLocation, howCollected, toolUsed.",
      },
      { status: 400 }
    );
  }

  if (type === "digital" && !fileBuffer) {
    return NextResponse.json(
      { error: "Digital evidence requires an uploaded file." },
      { status: 400 }
    );
  }

  const clockDriftMs = serverNow.getTime() - collectedAtClient.getTime();
  const clockDriftFlagged = Math.abs(clockDriftMs) > CLOCK_DRIFT_THRESHOLD_MS;

  let sha256Server: string | null = null;
  let scanStatus: "pending" | "clean" | "infected" | "scan_unavailable" = "pending";
  let objectKey: string | null = null;
  let objectVersionId: string | null = null;
  let lockMode = "COMPLIANCE";
  const retainUntil = new Date(serverNow.getTime() + retentionDays * 86_400_000);

  if (fileBuffer) {
    sha256Server = sha256Hex(fileBuffer);
    if (sha256Client && sha256Client !== sha256Server) {
      await appendAuditLog({
        incidentId: id,
        actorId: user.id,
        action: "evidence.hash_mismatch_rejected",
        targetType: "evidence",
        targetId: originalFilename ?? "upload",
        payload: { sha256Client, sha256Server },
      });
      return NextResponse.json(
        {
          error:
            "SHA-256 mismatch between browser capture hash and server recomputation. Upload rejected.",
          sha256Client,
          sha256Server,
        },
        { status: 400 }
      );
    }

    const scan = await scanBufferWithClamAv(fileBuffer);
    scanStatus = scan.status;
    if (scan.status === "infected") {
      await appendAuditLog({
        incidentId: id,
        actorId: user.id,
        action: "evidence.malware_rejected",
        targetType: "evidence",
        targetId: sha256Server,
        payload: { detail: scan.detail, originalFilename },
      });
      return NextResponse.json(
        { error: `Upload quarantined and rejected by malware scanner: ${scan.detail}` },
        { status: 422 }
      );
    }

    const bucket = process.env.S3_BUCKET_EVIDENCE ?? "ir-evidence";
    objectKey = `incidents/${id}/originals/${crypto.randomUUID()}`;
    const locked = await putLockedEvidenceObject({
      bucket,
      key: objectKey,
      body: fileBuffer,
      contentType: mimeType ?? "application/octet-stream",
      retainUntil,
      legalHold,
    });
    objectVersionId = locked.versionId;
    lockMode = locked.lockMode;
  }

  const tagPrefix = type === "physical" ? "PHY" : "DIG";
  const datePart = serverNow.toISOString().slice(0, 10).replace(/-/g, "");
  const tagNumber = `${tagPrefix}-${datePart}-${crypto.randomBytes(2).toString("hex").toUpperCase()}`;

  const created = await db.transaction(async (tx) => {
    const [item] = await tx
      .insert(evidenceItems)
      .values({
        incidentId: id,
        tagNumber,
        type,
        tlpLevel: authz.incident.tlpLevel,
        title,
        what,
        sourceSystem,
        collectedBy: user.id,
        currentCustodianId: user.id,
        collectedAtClient,
        collectedAtServer: serverNow,
        clockDriftMs,
        clockDriftFlagged,
        clientTimezone,
        whereLocation,
        howCollected,
        toolUsed,
        originalFilename,
        mimeType,
        byteSize: fileBuffer ? fileBuffer.length : 0,
        sha256Client,
        sha256Server,
        objectKey,
        objectVersionId,
        lockMode,
        retainUntil,
        legalHold,
        scanStatus,
        metadataJson,
        isOfflineQueued,
        clientMutationId,
      })
      .returning();

    await tx.insert(custodyEvents).values({
      evidenceId: item!.id,
      action: "collect",
      actorId: user.id,
      purpose: `Initial collection (${howCollected}) using ${toolUsed}`,
      sha256AtEvent: sha256Server,
      occurredAt: serverNow,
    });

    return item!;
  });

  await appendAuditLog({
    incidentId: id,
    actorId: user.id,
    action: "evidence.collected",
    targetType: "evidence",
    targetId: created.id,
    payload: {
      tagNumber: created.tagNumber,
      type: created.type,
      sha256Server,
      clockDriftMs,
      clockDriftFlagged,
      scanStatus,
    },
  });

  return NextResponse.json({ evidence: created }, { status: 201 });
}
