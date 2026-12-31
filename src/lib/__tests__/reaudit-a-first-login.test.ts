import { afterAll, describe, expect, it, vi } from "vitest";
import { db } from "@/db";
import { totpSecrets, users } from "@/db/schema";
import { hash } from "@node-rs/argon2";
import { generateSecret, generateSync } from "otplib";
import { encryptSecret } from "@/lib/crypto";
import { createSession } from "@/lib/auth";
import { POST as loginPost } from "@/app/api/auth/login/route";
import { POST as changePasswordPost } from "@/app/api/auth/change-password/route";
import { POST as totpSetupPost } from "@/app/api/auth/totp/setup/route";
import { POST as totpVerifyPost } from "@/app/api/auth/totp/verify/route";
import { GET as incidentsGet } from "@/app/api/incidents/route";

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

function extractSessionCookie(res: Response): string {
  const setCookie = res.headers.get("set-cookie") ?? "";
  const m = setCookie.match(/ir_session=([^;]+)/);
  return m ? m[1]! : "";
}

describe("Re-audit Task A: First sign-in flow and MFA enforcement on change-password", () => {
  afterAll(() => {
    activeCookie = "";
  });

  it("completes seed -> login -> change-password -> enrol TOTP -> list incidents", async () => {
    activeCookie = "";
    const email = `reaudit-a-fresh-${Date.now()}@test.local`;
    const initialPass = "SeedAdminPass1234!";
    const newPass = "ChangedAdminPass1234!";

    await db.insert(users).values({
      email,
      displayName: "Fresh Admin A",
      passwordHash: await hash(initialPass),
      orgRole: "administrator",
      mustChangePassword: true,
      totpEnabled: false,
    });

    // 1. Real sign-in route
    const loginRes = await loginPost(
      new Request("http://localhost:3000/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password: initialPass }),
      })
    );
    expect(loginRes.status).toBe(200);
    expect(activeCookie).toBeTruthy();

    // 2. Change password succeeds when user has no MFA factor yet
    const cpRes = await changePasswordPost(
      new Request("http://localhost:3000/api/auth/change-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ currentPassword: initialPass, newPassword: newPass }),
      })
    );
    expect(cpRes.status).toBe(200);

    // 3. Enrol TOTP
    const setupRes = await totpSetupPost();
    expect(setupRes.status).toBe(200);
    const { secret } = await setupRes.json();
    const code = generateSync({ secret });

    const verifyRes = await totpVerifyPost(
      new Request("http://localhost:3000/api/auth/totp/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code }),
      })
    );
    expect(verifyRes.status).toBe(200);

    // 4. List incidents now succeeds
    const incRes = await incidentsGet();
    expect(incRes.status).toBe(200);
  });

  it("blocks change-password when user already has MFA enrolled and session has not verified MFA", async () => {
    activeCookie = "";
    const email = `reaudit-a-mfa-${Date.now()}@test.local`;
    const pass = "ExistingPass1234!";
    const secret = generateSecret();

    const [u] = await db
      .insert(users)
      .values({
        email,
        displayName: "MFA User A",
        passwordHash: await hash(pass),
        orgRole: "responder",
        mustChangePassword: true,
        totpEnabled: true,
      })
      .returning();

    await db.insert(totpSecrets).values({
      userId: u!.id,
      encryptedSecret: encryptSecret(secret),
      verifiedAt: new Date(),
    });

    // Unverified session for a user who already has MFA enrolled
    const { rawToken } = await createSession({ userId: u!.id, mfaVerified: false });
    activeCookie = rawToken;

    // Must NOT allow changing password without passing MFA
    const cpRes = await changePasswordPost(
      new Request("http://localhost:3000/api/auth/change-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          currentPassword: pass,
          newPassword: "AnotherStrongPassword123!",
        }),
      })
    );
    expect(cpRes.status).toBe(401);
  });
});
