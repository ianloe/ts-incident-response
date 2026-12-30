import { db } from "@/db";
import { auditCheckpoints, auditLog } from "@/db/schema";
import { asc, desc } from "drizzle-orm";
import { hmacSha256Hex, sha256Hex } from "./crypto";
import { PutObjectCommand, S3Client } from "@aws-sdk/client-s3";

export const GENESIS_HASH = "0".repeat(64);

export interface AuditEntryInput {
  incidentId?: string | null;
  actorId?: string | null;
  action: string;
  targetType: string;
  targetId: string;
  payload?: Record<string, unknown>;
}

/**
 * Canonicalises JSON keys deterministically so entry hashes are reproducible.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) =>
    a.localeCompare(b)
  );
  return `{${entries
    .map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`)
    .join(",")}}`;
}

export function computeAuditEntryHash(params: {
  prevHash: string;
  incidentId: string | null;
  actorId: string | null;
  action: string;
  targetType: string;
  targetId: string;
  payloadJson: Record<string, unknown>;
  createdAtIso: string;
}): string {
  const material = [
    params.prevHash,
    params.incidentId ?? "",
    params.actorId ?? "",
    params.action,
    params.targetType,
    params.targetId,
    canonicalJson(params.payloadJson),
    params.createdAtIso,
  ].join("|");
  return sha256Hex(material);
}

/**
 * Appends a hash-chained row to audit_log inside a serialised transaction.
 */
export async function appendAuditLog(entry: AuditEntryInput) {
  return await db.transaction(async (tx) => {
    const [latest] = await tx
      .select({ seq: auditLog.seq, entryHash: auditLog.entryHash })
      .from(auditLog)
      .orderBy(desc(auditLog.seq))
      .limit(1);

    const prevHash = latest?.entryHash ?? GENESIS_HASH;
    const now = new Date();
    const payloadJson = entry.payload ?? {};
    const entryHash = computeAuditEntryHash({
      prevHash,
      incidentId: entry.incidentId ?? null,
      actorId: entry.actorId ?? null,
      action: entry.action,
      targetType: entry.targetType,
      targetId: entry.targetId,
      payloadJson,
      createdAtIso: now.toISOString(),
    });

    const [inserted] = await tx
      .insert(auditLog)
      .values({
        incidentId: entry.incidentId ?? null,
        actorId: entry.actorId ?? null,
        action: entry.action,
        targetType: entry.targetType,
        targetId: entry.targetId,
        payloadJson,
        prevHash,
        entryHash,
        createdAt: now,
      })
      .returning();

    return inserted!;
  });
}

export interface AuditVerificationResult {
  valid: boolean;
  totalEntries: number;
  brokenAtSeq: number | null;
  reason: string | null;
}

/**
 * Recomputes every entry hash and verifies prevHash links from genesis.
 */
export async function verifyAuditChain(): Promise<AuditVerificationResult> {
  const rows = await db.select().from(auditLog).orderBy(asc(auditLog.seq));

  let expectedPrev = GENESIS_HASH;
  let expectedSeq = 1;

  for (const row of rows) {
    if (row.seq !== expectedSeq) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: row.seq,
        reason: `Sequence gap detected: expected ${expectedSeq}, found ${row.seq} (possible row deletion).`,
      };
    }

    if (row.prevHash !== expectedPrev) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: row.seq,
        reason: `Previous hash mismatch at sequence ${row.seq}.`,
      };
    }

    const recomputed = computeAuditEntryHash({
      prevHash: row.prevHash,
      incidentId: row.incidentId,
      actorId: row.actorId,
      action: row.action,
      targetType: row.targetType,
      targetId: row.targetId,
      payloadJson: row.payloadJson,
      createdAtIso: row.createdAt.toISOString(),
    });

    if (recomputed !== row.entryHash) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: row.seq,
        reason: `Entry hash mismatch at sequence ${row.seq} (row payload or metadata altered).`,
      };
    }

    expectedPrev = row.entryHash;
    expectedSeq += 1;
  }

  return {
    valid: true,
    totalEntries: rows.length,
    brokenAtSeq: null,
    reason: null,
  };
}

/**
 * Publishes a signed checkpoint of the current audit chain head.
 * Uploads to RustFS Object Lock bucket when configured; always records locally.
 */
export async function publishAuditCheckpoint() {
  const rows = await db
    .select({ seq: auditLog.seq, entryHash: auditLog.entryHash })
    .from(auditLog)
    .orderBy(asc(auditLog.seq));

  if (rows.length === 0) {
    return null;
  }

  const first = rows[0]!;
  const last = rows[rows.length - 1]!;
  const material = `${first.seq}:${last.seq}:${last.entryHash}`;
  const hmacSignature = hmacSha256Hex(material);
  const objectKey = `checkpoints/seq-${first.seq}-${last.seq}-${Date.now()}.json`;

  let storageStatus = "local_only";
  if (process.env.S3_ENDPOINT && process.env.S3_ACCESS_KEY && process.env.S3_SECRET_KEY) {
    try {
      const s3 = new S3Client({
        endpoint: process.env.S3_ENDPOINT,
        region: process.env.S3_REGION ?? "ap-southeast-1",
        credentials: {
          accessKeyId: process.env.S3_ACCESS_KEY,
          secretAccessKey: process.env.S3_SECRET_KEY,
        },
        forcePathStyle: true,
      });
      await s3.send(
        new PutObjectCommand({
          Bucket: process.env.S3_BUCKET_AUDIT ?? "ir-audit-checkpoints",
          Key: objectKey,
          Body: JSON.stringify({
            seqFrom: first.seq,
            seqTo: last.seq,
            headHash: last.entryHash,
            hmacSignature,
            publishedAt: new Date().toISOString(),
          }),
          ContentType: "application/json",
        })
      );
      storageStatus = "locked_s3";
    } catch {
      storageStatus = "local_only";
    }
  }

  const [checkpoint] = await db
    .insert(auditCheckpoints)
    .values({
      seqFrom: first.seq,
      seqTo: last.seq,
      headHash: last.entryHash,
      hmacSignature,
      objectKey,
      storageStatus,
    })
    .returning();

  return checkpoint;
}
