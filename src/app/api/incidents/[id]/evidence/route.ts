import { NextResponse } from "next/server";
import { db } from "@/db";
import {
  custodyEvents,
  custodyTransferRequests,
  evidenceDerivedObjects,
  evidenceDisposalRequests,
  evidenceItems,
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

  return NextResponse.json({
    items,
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
    const form = await req.formData();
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
    retentionDays = Math.max(1, Number(form.get("retentionDays") ?? "2555"));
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
      fileBuffer = Buffer.from(await file.arrayBuffer());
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
    retentionDays = Math.max(1, Number(body.retentionDays ?? 2555));
    legalHold = Boolean(body.legalHold);
    metadataJson = typeof body.metadataJson === "object" && body.metadataJson ? body.metadataJson : {};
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
