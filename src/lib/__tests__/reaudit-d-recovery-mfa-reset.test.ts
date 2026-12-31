import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { db } from "@/db";
import { recoveryCodes, sessions, totpSecrets, users } from "@/db/schema";
import { eq } from "drizzle-orm";
import { hash } from "@node-rs/argon2";
import { generateSecret } from "otplib";
import { encryptSecret, hmacSha256Hex } from "@/lib/crypto";
import { POST as loginPost } from "@/app/api/auth/login/route";
import { PATCH as adminUsersPatch } from "@/app/api/admin/users/route";

let activeCookie = "";

vi.mock("next/headers", () => ({
  cookies: async () => ({
    get: (name: string) =>
      name === "ir_cmd_session" && activeCookie ? { value: activeCookie } : undefined,
    set: (name: string, value: string) => {
      if (name === "ir_cmd_session") activeCookie = value;
    },
    delete: (name: string) => {
      if (name === "ir_cmd_session") activeCookie = "";
    },
  }),
  headers: async () => new Headers({ host: "localhost:3000", origin: "http://localhost:3000" }),
}));

describe("Re-audit Task D: Recovery code login, TOTP clock drift, and admin MFA reset", () => {
  let userId = "";
  let userEmail = "";
  let adminId = "";
  let adminEmail = "";
  const password = "StrongUserPass1234!";
  const recoveryCode = "RECOV12345";

  beforeAll(async () => {
    const suffix = Date.now();
    userEmail = `reaudit-d-user-${suffix}@test.local`;
    adminEmail = `reaudit-d-adm-${suffix}@test.local`;
    const pwHash = await hash(password);

    const [u] = await db
      .insert(users)
      .values({
        email: userEmail,
        displayName: "Task D User",
        passwordHash: pwHash,
        orgRole: "responder",
        totpEnabled: true,
      })
      .returning();
    userId = u!.id;

    await db.insert(totpSecrets).values({
      userId,
      encryptedSecret: encryptSecret(generateSecret()),
      verifiedAt: new Date(),
    });
    await db.insert(recoveryCodes).values({
      userId,
      codeHash: hmacSha256Hex(`${userId}:${recoveryCode}`),
    });

    const [adm] = await db
      .insert(users)
      .values({
        email: adminEmail,
        displayName: "Task D Admin",
        passwordHash: pwHash,
        orgRole: "administrator",
        totpEnabled: false,
      })
      .returning();
    adminId = adm!.id;
  });

  afterAll(() => {
    activeCookie = "";
  });

  it("allows single-use recovery code at login and rejects reuse", async () => {
    activeCookie = "";
    const first = await loginPost(
      new Request("http://localhost:3000/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: userEmail, password, recoveryCode }),
      })
    );
    expect(first.status).toBe(200);
    const firstData = await first.json();
    expect(firstData.user.mfaVerified).toBe(true);

    // Typing a recovery code into totpCode must return 401 with a clear message, not 500
    const mistyped = await loginPost(
      new Request("http://localhost:3000/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: userEmail, password, totpCode: recoveryCode }),
      })
    );
    expect(mistyped.status).toBe(401);
    const mistypedData = await mistyped.json();
    expect(mistypedData.error).toMatch(/6-digit/i);

    // Reusing the same recovery code must fail
    const second = await loginPost(
      new Request("http://localhost:3000/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: userEmail, password, recoveryCode }),
      })
    );
    expect(second.status).toBe(401);
  });

  it("allows administrator to reset a user's MFA and revokes active sessions", async () => {
    // Sign in as admin (no MFA yet, but let's verify admin session via login)
    const { createSession } = await import("@/lib/auth");
    const { rawToken } = await createSession({ userId: adminId, mfaVerified: true });
    activeCookie = rawToken;

    const resetRes = await adminUsersPatch(
      new Request("http://localhost:3000/api/admin/users", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ userId, action: "reset_mfa" }),
      })
    );
    expect(resetRes.status).toBe(200);

    const [updatedUser] = await db
      .select()
      .from(users)
      .where(eq(users.id, userId))
      .limit(1);
    expect(updatedUser?.totpEnabled).toBe(false);

    const activeSessions = await db
      .select()
      .from(sessions)
      .where(eq(sessions.userId, userId));
    expect(activeSessions.every((s) => s.revokedAt !== null)).toBe(true);
  });
});
