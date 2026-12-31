import { db } from "@/db";
import { auditCheckpoints, auditLog } from "@/db/schema";
import { asc, desc, sql } from "drizzle-orm";
import { hmacSha256Hex, sha256Hex } from "./crypto";
import { PutObjectCommand, S3Client } from "@aws-sdk/client-s3";

export const GENESIS_HASH = "0".repeat(64);
const AUDIT_LOCK_KEY = 9042001;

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
 * Treats undefined identically to JSON.stringify / PostgreSQL jsonb:
 * - Object properties with undefined values are omitted.
 * - Array elements that are undefined become null.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || value === undefined) {
    return "null";
  }
  if (typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value
      .map((item) => (item === undefined ? "null" : canonicalJson(item)))
      .join(",")}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => a.localeCompare(b));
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
 * Appends a hash-chained row to audit_log inside a transaction serialised
 * by pg_advisory_xact_lock and a gapless chain_seq counter.
 */
export async function appendAuditLog(entry: AuditEntryInput) {
  return await db.transaction(async (tx) => {
    await tx.execute(sql`SELECT pg_advisory_xact_lock(${AUDIT_LOCK_KEY})`);

    const [latest] = await tx
      .select({
        seq: auditLog.seq,
        chainSeq: auditLog.chainSeq,
        epoch: auditLog.epoch,
        entryHash: auditLog.entryHash,
      })
      .from(auditLog)
      .orderBy(desc(auditLog.chainSeq), desc(auditLog.seq))
      .limit(1);

    const prevHash = latest?.entryHash ?? GENESIS_HASH;
    const nextChainSeq = (latest?.chainSeq && latest.chainSeq > 0 ? latest.chainSeq : latest?.seq ?? 0) + 1;
    const epoch = latest?.epoch ?? 1;
    const now = new Date();
    const payloadJson = entry.payload
      ? (JSON.parse(canonicalJson(entry.payload)) as Record<string, unknown>)
      : {};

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
        chainSeq: nextChainSeq,
        epoch,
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
  epochs: Array<{
    epoch: number;
    seq: number;
    reason: string;
    recordedAt: string;
  }>;
}

/**
 * Recomputes every entry hash and verifies prevHash links and gapless chainSeq.
 * Reports any recorded new chain epochs openly.
 */
export async function verifyAuditChain(): Promise<AuditVerificationResult> {
  const rows = await db
    .select()
    .from(auditLog)
    .orderBy(asc(auditLog.chainSeq), asc(auditLog.seq));

  const epochs: AuditVerificationResult["epochs"] = [];
  let latestEpochIndex = -1;

  for (let i = 0; i < rows.length; i++) {
    const row = rows[i]!;
    if (row.action === "audit.new_chain_epoch") {
      const payload = row.payloadJson ?? {};
      const sigMaterial = `${row.epoch}:${row.chainSeq}:${String(payload.breakDescription ?? "")}`;
      const expectedSig = hmacSha256Hex(sigMaterial);
      if (payload.epochSignature !== expectedSig) {
        return {
          valid: false,
          totalEntries: rows.length,
          brokenAtSeq: row.seq,
          reason: `Invalid epoch signature at seq ${row.seq}.`,
          epochs,
        };
      }
      epochs.push({
        epoch: row.epoch,
        seq: row.seq,
        reason: String(payload.breakDescription ?? "New chain epoch"),
        recordedAt: row.createdAt.toISOString(),
      });
      latestEpochIndex = i;
    }
  }

  const startIndex = latestEpochIndex >= 0 ? latestEpochIndex + 1 : 0;
  let expectedPrev =
    latestEpochIndex >= 0 ? rows[latestEpochIndex]!.entryHash : GENESIS_HASH;
  let expectedChainSeq =
    latestEpochIndex >= 0 ? rows[latestEpochIndex]!.chainSeq + 1 : 1;

  for (let i = startIndex; i < rows.length; i++) {
    const row = rows[i]!;
    if (row.chainSeq === 0 && latestEpochIndex < 0) {
      expectedPrev = row.entryHash;
      expectedChainSeq = row.seq + 1;
      continue;
    }

    if (row.chainSeq !== expectedChainSeq) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: row.seq,
        reason: `Chain sequence gap detected: expected chain_seq ${expectedChainSeq}, found ${row.chainSeq} (possible row deletion).`,
        epochs,
      };
    }

    if (row.prevHash !== expectedPrev) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: row.seq,
        reason: `Previous hash mismatch at seq ${row.seq} (chain_seq ${row.chainSeq}).`,
        epochs,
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
        reason: `Entry hash mismatch at seq ${row.seq} (row payload or metadata altered).`,
        epochs,
      };
    }

    expectedPrev = row.entryHash;
    expectedChainSeq += 1;
  }

  return {
    valid: true,
    totalEntries: rows.length,
    brokenAtSeq: null,
    reason: null,
    epochs,
  };
}

/**
 * Publishes a signed checkpoint of the current audit chain head.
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
        region: process.env.S3_REGION ?? "us-east-1",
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
