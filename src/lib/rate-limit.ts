import { db } from "@/db";
import { rateLimits } from "@/db/schema";
import { eq, sql } from "drizzle-orm";

/**
 * Extracts client IP from X-Forwarded-For ONLY when TRUSTED_PROXY_COUNT > 0,
 * counting from the right so spoofed leftmost headers are ignored.
 */
export function extractClientIp(req: Request): string {
  const trustedCount = Number(process.env.TRUSTED_PROXY_COUNT ?? "0");
  if (!Number.isInteger(trustedCount) || trustedCount <= 0) {
    return "direct";
  }
  const xff = req.headers.get("x-forwarded-for");
  if (!xff) return "direct";
  const parts = xff
    .split(",")
    .map((p) => p.trim())
    .filter(Boolean);
  if (parts.length === 0) return "direct";
  const idx = Math.max(0, parts.length - trustedCount);
  return parts[idx] ?? "direct";
}

/**
 * Enforces per-IP rate limiting only when a real client IP is known
 * (i.e. not the shared "direct" fallback when TRUSTED_PROXY_COUNT is unset).
 */
export async function checkIpRateLimitDb(
  prefix: string,
  ip: string,
  maxAttempts: number,
  windowMs: number
): Promise<{ allowed: boolean; retryAfterSec: number }> {
  if (!ip || ip === "direct") {
    return { allowed: true, retryAfterSec: 0 };
  }
  return await checkRateLimitDb(`${prefix}:ip:${ip}`, maxAttempts, windowMs);
}

/**
 * PostgreSQL-backed rate limiter with exponential lockout delay.
 */
export async function checkRateLimitDb(
  key: string,
  maxAttempts: number,
  windowMs: number
): Promise<{ allowed: boolean; retryAfterSec: number }> {
  const now = new Date();
  const nextWindow = new Date(now.getTime() + windowMs);

  return await db.transaction(async (tx) => {
    await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtext(${key}))`);

    const [existing] = await tx
      .select()
      .from(rateLimits)
      .where(eq(rateLimits.key, key))
      .limit(1);

    if (!existing) {
      await tx.insert(rateLimits).values({
        key,
        attempts: 1,
        lockedUntil: null,
        windowResetAt: nextWindow,
        updatedAt: now,
      });
      return { allowed: true, retryAfterSec: 0 };
    }

    if (existing.lockedUntil && existing.lockedUntil > now) {
      return {
        allowed: false,
        retryAfterSec: Math.max(
          1,
          Math.ceil((existing.lockedUntil.getTime() - now.getTime()) / 1000)
        ),
      };
    }

    const windowExpired = existing.windowResetAt <= now;
    const nextAttempts = windowExpired ? 1 : existing.attempts + 1;
    const resetAt = windowExpired ? nextWindow : existing.windowResetAt;

    let lockedUntil: Date | null = null;
    if (nextAttempts > maxAttempts) {
      const excess = nextAttempts - maxAttempts;
      const lockoutSec = Math.min(900, 15 * Math.pow(2, excess - 1));
      lockedUntil = new Date(now.getTime() + lockoutSec * 1000);
    }

    await tx
      .update(rateLimits)
      .set({
        attempts: nextAttempts,
        lockedUntil,
        windowResetAt: resetAt,
        updatedAt: now,
      })
      .where(eq(rateLimits.key, key));

    if (lockedUntil) {
      return {
        allowed: false,
        retryAfterSec: Math.max(
          1,
          Math.ceil((lockedUntil.getTime() - now.getTime()) / 1000)
        ),
      };
    }

    return { allowed: true, retryAfterSec: 0 };
  });
}

export async function resetRateLimitDb(key: string): Promise<void> {
  await db.delete(rateLimits).where(eq(rateLimits.key, key));
}
