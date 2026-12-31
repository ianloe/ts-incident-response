import { drizzle } from "drizzle-orm/node-postgres";
import { Pool } from "pg";
import { asc, desc, sql } from "drizzle-orm";
import { auditLog } from "../src/db/schema";
import { computeAuditEntryHash, GENESIS_HASH } from "../src/lib/audit";
import { hmacSha256Hex, sha256Hex } from "../src/lib/crypto";

async function main() {
  const adminUrl = process.env.DATABASE_ADMIN_URL ?? process.env.DATABASE_URL;
  if (!adminUrl) throw new Error("DATABASE_ADMIN_URL or DATABASE_URL must be set");

  const pool = new Pool({ connectionString: adminUrl });
  const db = drizzle(pool);

  await db.transaction(async (tx) => {
    await tx.execute(sql`SELECT pg_advisory_xact_lock(9042001)`);

    const rows = await tx.select().from(auditLog).orderBy(asc(auditLog.seq));
    const latest = rows[rows.length - 1];
    const nextEpoch = (latest?.epoch ?? 1) + 1;
    const nextChainSeq = (latest?.seq ?? 0) + 1;
    const breakDescription =
      process.argv[2] ??
      `Chain epoch ${nextEpoch} started after pre-lock migration (total legacy rows: ${rows.length}).`;

    const epochSignature = hmacSha256Hex(
      `${nextEpoch}:${nextChainSeq}:${breakDescription}`
    );
    const prevHash = sha256Hex(`EPOCH:${nextEpoch}:${latest?.entryHash ?? GENESIS_HASH}`);
    const now = new Date();
    const payloadJson = {
      breakDescription,
      previousHeadSeq: latest?.seq ?? 0,
      previousHeadHash: latest?.entryHash ?? GENESIS_HASH,
      epochSignature,
    };

    const entryHash = computeAuditEntryHash({
      prevHash,
      incidentId: null,
      actorId: null,
      action: "audit.new_chain_epoch",
      targetType: "audit_log",
      targetId: `epoch-${nextEpoch}`,
      payloadJson,
      createdAtIso: now.toISOString(),
    });

    await tx.insert(auditLog).values({
      chainSeq: nextChainSeq,
      epoch: nextEpoch,
      action: "audit.new_chain_epoch",
      targetType: "audit_log",
      targetId: `epoch-${nextEpoch}`,
      payloadJson,
      prevHash,
      entryHash,
      createdAt: now,
    });

    console.log(`Recorded signed new chain epoch ${nextEpoch} at chain_seq ${nextChainSeq}.`);
  });

  await pool.end();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
