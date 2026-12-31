import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { sessions, users } from "@/db/schema";
import { eq } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin, verifyPassword } from "@/lib/auth";
import { checkRateLimitDb, extractClientIp } from "@/lib/rate-limit";

const reauthSchema = z.object({
  password: z.string().min(1),
});

export async function POST(req: Request) {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const user = await getCurrentUser({ allowUnverifiedMfa: true });
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }

  const ip = extractClientIp(req);
  const rl = await checkRateLimitDb(`reauth:acct:${user.id}:${ip}`, 5, 60_000);
  if (!rl.allowed) {
    return NextResponse.json(
      { error: "Too many re-authentication attempts." },
      { status: 429, headers: { "Retry-After": String(rl.retryAfterSec) } }
    );
  }

  const body = await req.json().catch(() => null);
  const parsed = reauthSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Password required" }, { status: 400 });
  }

  const [dbUser] = await db
    .select({ passwordHash: users.passwordHash })
    .from(users)
    .where(eq(users.id, user.id))
    .limit(1);

  if (!dbUser?.passwordHash) {
    return NextResponse.json({ error: "Password not configured" }, { status: 400 });
  }

  const ok = await verifyPassword(dbUser.passwordHash, parsed.data.password);
  if (!ok) {
    return NextResponse.json({ error: "Incorrect password" }, { status: 401 });
  }

  const now = new Date();
  await db
    .update(sessions)
    .set({ reauthVerifiedAt: now })
    .where(eq(sessions.id, user.sessionId));

  return NextResponse.json({ ok: true, reauthVerifiedAt: now.toISOString() });
}
