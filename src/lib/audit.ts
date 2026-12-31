import { db } from "@/db";
import { auditCheckpoints, auditLog } from "@/db/schema";
import { asc, desc, sql } from "drizzle-orm";
import { hmacSha256Hex, sha256Hex } from "./crypto";
import { listAndReadAuditCheckpoints, putLockedEvidenceObject } from "./s3";

export const GENESIS_HASH = "0".repeat(64);
export const CURRENT_HASH_VERSION = 2;
const AUDIT_LOCK_KEY = 9042001;
const CHECKPOINT_INTERVAL_ENTRIES = 100;
const CHECKPOINT_INTERVAL_MS = 5 * 60 * 1000;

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
  hashVersion?: number;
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
  if ((params.hashVersion ?? 1) >= 2) {
    return hmacSha256Hex(material);
  }
  return sha256Hex(material);
}

/**
 * Appends a hash-chained row to audit_log inside a transaction serialised
 * by pg_advisory_xact_lock and a gapless chain_seq counter.
 */
export async function appendAuditLog(entry: AuditEntryInput) {
  const inserted = await db.transaction(async (tx) => {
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
      hashVersion: CURRENT_HASH_VERSION,
    });

    const [inserted] = await tx
      .insert(auditLog)
      .values({
        chainSeq: nextChainSeq,
        epoch,
        hashVersion: CURRENT_HASH_VERSION,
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

  await maybeAutoCheckpoint(inserted.chainSeq);
  return inserted;
}

let lastAutoCheckpointAttemptAt = 0;

/**
 * Publishes an automatic checkpoint every CHECKPOINT_INTERVAL_ENTRIES or
 * CHECKPOINT_INTERVAL_MS.
 */
async function maybeAutoCheckpoint(chainSeq: number) {
  const nowMs = Date.now();
  if (nowMs - lastAutoCheckpointAttemptAt < 10_000 && chainSeq % CHECKPOINT_INTERVAL_ENTRIES !== 0) {
    return;
  }
  lastAutoCheckpointAttemptAt = nowMs;
  try {
    const [latestCp] = await db
      .select({ createdAt: auditCheckpoints.createdAt })
      .from(auditCheckpoints)
      .orderBy(desc(auditCheckpoints.createdAt))
      .limit(1);

    const dueByCount = chainSeq > 0 && chainSeq % CHECKPOINT_INTERVAL_ENTRIES === 0;
    const dueByTime =
      !latestCp ||
      Date.now() - latestCp.createdAt.getTime() >= CHECKPOINT_INTERVAL_MS;

    if (dueByCount || dueByTime) {
      await publishAuditCheckpoint();
    }
  } catch (err) {
    console.warn(
      "[AUDIT CHECKPOINT WARNING] Automatic checkpoint failed:",
      err instanceof Error ? err.message : err
    );
  }
}

export interface AuditVerificationResult {
  valid: boolean;
  totalEntries: number;
  brokenAtSeq: number | null;
  reason: string | null;
  legacyForks: Array<{
    seq: number;
    expectedPrev: string;
    actualPrev: string;
  }>;
  epochs: Array<{
    epoch: number;
    seq: number;
    reason: string;
    recordedAt: string;
  }>;
}

/**
 * Pure row-level verification used by verifyAuditChain().
 * Verifies every row (including legacy chain_seq = 0 rows and pre-epoch rows)
 * using its recorded hash_version, and reports existing forks openly.
 */
export function verifyAuditRows(
  rows: Array<typeof auditLog.$inferSelect>
): AuditVerificationResult {
  const epochs: AuditVerificationResult["epochs"] = [];
  const legacyForks: AuditVerificationResult["legacyForks"] = [];
  let latestEpochIndex = -1;

  for (let i = 0; i < rows.length; i++) {
    const row = rows[i]!;
    if (row.action === "audit.new_chain_epoch") {
      const payload = row.payloadJson ?? {};
      epochs.push({
        epoch: row.epoch,
        seq: row.seq,
        reason: String(payload.breakDescription ?? "New chain epoch"),
        recordedAt: row.createdAt.toISOString(),
      });
      latestEpochIndex = i;
    }
  }

  if (latestEpochIndex >= 0) {
    const latestEpoch = rows[latestEpochIndex]!;
    const payload = latestEpoch.payloadJson ?? {};
    const sigMaterial = `${latestEpoch.epoch}:${latestEpoch.chainSeq}:${String(payload.breakDescription ?? "")}`;
    const expectedSig = hmacSha256Hex(sigMaterial);
    if (payload.epochSignature !== expectedSig) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: latestEpoch.seq,
        reason: `Invalid epoch signature at seq ${latestEpoch.seq}.`,
        legacyForks,
        epochs,
      };
    }
  }

  // Verify entry hashes for ALL rows (including legacy chain_seq = 0).
  // Discrepancies prior to a signed new_chain_epoch are recorded in legacyForks;
  // any mismatch in the active epoch (or when no epoch exists) fails verification.
  let legacyPrev = GENESIS_HASH;
  for (let i = 0; i < rows.length; i++) {
    const row = rows[i]!;
    const isPreEpoch = latestEpochIndex >= 0 && i < latestEpochIndex;

    if (row.action !== "audit.new_chain_epoch") {
      const recomputed = computeAuditEntryHash({
        prevHash: row.prevHash,
        incidentId: row.incidentId,
        actorId: row.actorId,
        action: row.action,
        targetType: row.targetType,
        targetId: row.targetId,
        payloadJson: row.payloadJson,
        createdAtIso: row.createdAt.toISOString(),
        hashVersion: row.hashVersion,
      });

      if (recomputed !== row.entryHash) {
        if (isPreEpoch) {
          legacyForks.push({
            seq: row.seq,
            expectedPrev: recomputed,
            actualPrev: row.entryHash,
          });
        } else {
          return {
            valid: false,
            totalEntries: rows.length,
            brokenAtSeq: row.seq,
            reason: `Entry hash mismatch at seq ${row.seq} (row payload or metadata altered).`,
            legacyForks,
            epochs,
          };
        }
      }
    }

    if (row.chainSeq === 0) {
      if (i > 0 && row.prevHash !== legacyPrev) {
        legacyForks.push({
          seq: row.seq,
          expectedPrev: legacyPrev,
          actualPrev: row.prevHash,
        });
      }
      legacyPrev = row.entryHash;
    }
  }

  if (legacyForks.length > 0 && latestEpochIndex < 0) {
    return {
      valid: false,
      totalEntries: rows.length,
      brokenAtSeq: legacyForks[0]!.seq,
      reason: `Legacy audit chain fork detected at seq ${legacyForks[0]!.seq} with no recorded epoch.`,
      legacyForks,
      epochs,
    };
  }

  const startIndex = latestEpochIndex >= 0 ? latestEpochIndex + 1 : 0;
  let expectedPrev =
    latestEpochIndex >= 0 ? rows[latestEpochIndex]!.entryHash : GENESIS_HASH;
  let expectedChainSeq =
    latestEpochIndex >= 0 ? rows[latestEpochIndex]!.chainSeq + 1 : 1;

  for (let i = startIndex; i < rows.length; i++) {
    const row = rows[i]!;
    if (row.chainSeq === 0) {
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
        legacyForks,
        epochs,
      };
    }

    if (row.prevHash !== expectedPrev) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: row.seq,
        reason: `Previous hash mismatch at seq ${row.seq} (chain_seq ${row.chainSeq}).`,
        legacyForks,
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
    legacyForks,
    epochs,
  };
}

/**
 * Recomputes every entry hash and verifies prevHash links, gapless chainSeq,
 * and S3 Object Lock checkpoints.
 */
export async function verifyAuditChain(): Promise<AuditVerificationResult> {
  const rows = await db
    .select()
    .from(auditLog)
    .orderBy(asc(auditLog.chainSeq), asc(auditLog.seq));

  const rowCheck = verifyAuditRows(rows);
  if (!rowCheck.valid) {
    return rowCheck;
  }

  const { epochs, legacyForks } = rowCheck;

  // Verify against S3 Object Lock checkpoints and DB checkpoints
  const bySeq = new Map(rows.map((r) => [r.seq, r]));
  const bucket = process.env.S3_BUCKET_AUDIT ?? "ir-audit-checkpoints";
  const s3Result = await listAndReadAuditCheckpoints(bucket);
  const dbCheckpoints = await db.select().from(auditCheckpoints);

  if (s3Result.error && dbCheckpoints.some((c) => c.storageStatus === "locked_s3")) {
    return {
      valid: false,
      totalEntries: rows.length,
      brokenAtSeq: null,
      reason: `Cannot read S3 audit checkpoints: ${s3Result.error}`,
      legacyForks,
      epochs,
    };
  }

  for (const cp of s3Result.checkpoints) {
    const material = `${cp.seqFrom}:${cp.seqTo}:${cp.headHash}`;
    if (hmacSha256Hex(material) !== cp.hmacSignature) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: cp.seqTo,
        reason: `Invalid HMAC signature on S3 checkpoint ${cp.key}.`,
        legacyForks,
        epochs,
      };
    }
    const rowAtHead = bySeq.get(cp.seqTo);
    if (!rowAtHead) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: cp.seqTo,
        reason: `Audit chain is shorter than published S3 checkpoint (missing seq ${cp.seqTo}).`,
        legacyForks,
        epochs,
      };
    }
    if (rowAtHead.entryHash !== cp.headHash) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: cp.seqTo,
        reason: `Audit chain differs from published S3 checkpoint at seq ${cp.seqTo}.`,
        legacyForks,
        epochs,
      };
    }
  }

  for (const cp of dbCheckpoints) {
    const rowAtHead = bySeq.get(cp.seqTo);
    if (!rowAtHead) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: cp.seqTo,
        reason: `Audit chain is shorter than recorded checkpoint (missing seq ${cp.seqTo}).`,
        legacyForks,
        epochs,
      };
    }
    if (rowAtHead.entryHash !== cp.headHash) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: cp.seqTo,
        reason: `Audit chain differs from recorded checkpoint at seq ${cp.seqTo}.`,
        legacyForks,
        epochs,
      };
    }
  }

  return {
    valid: true,
    totalEntries: rows.length,
    brokenAtSeq: null,
    reason: null,
    legacyForks,
    epochs,
  };
}

/**
 * Publishes a signed checkpoint of the current audit chain head to Object Lock S3.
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

  let storageStatus = "publish_failed";
  let warning: string | undefined;

  if (!process.env.S3_ENDPOINT || !process.env.S3_ACCESS_KEY || !process.env.S3_SECRET_KEY) {
    warning = "S3 object storage is not configured; audit checkpoint could not be locked remotely.";
    console.warn(`[AUDIT CHECKPOINT WARNING] ${warning}`);
  } else {
    try {
      const bucket = process.env.S3_BUCKET_AUDIT ?? "ir-audit-checkpoints";
      const retainUntil = new Date(Date.now() + 2555 * 86_400_000);
      await putLockedEvidenceObject({
        bucket,
        key: objectKey,
        body: Buffer.from(
          JSON.stringify({
            seqFrom: first.seq,
            seqTo: last.seq,
            headHash: last.entryHash,
            hmacSignature,
            publishedAt: new Date().toISOString(),
          }),
          "utf-8"
        ),
        contentType: "application/json",
        retainUntil,
        legalHold: false,
      });
      storageStatus = "locked_s3";
    } catch (err) {
      warning = err instanceof Error ? err.message : "Failed to upload audit checkpoint to S3";
      console.warn(`[AUDIT CHECKPOINT WARNING] ${warning}`);
      storageStatus = "publish_failed";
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

  return { ...checkpoint!, warning };
}
