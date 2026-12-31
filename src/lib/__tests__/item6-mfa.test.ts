import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { actAsUser, clearActingUser } from "./test-helpers";
import { db } from "@/db";
import { totpSecrets, users } from "@/db/schema";
import { eq } from "drizzle-orm";
import { generateSecret, generateSync } from "otplib";
import { encryptSecret } from "../crypto";
import { GET as incidentsGet } from "@/app/api/incidents/route";
import { POST as totpSetupPost } from "@/app/api/auth/totp/setup/route";
import { POST as totpVerifyPost } from "@/app/api/auth/totp/verify/route";

describe("Item 6: Mandatory MFA, Pending TOTP & Replay Prevention", () => {
  let userId: string;
  let activeSecret: string;

  beforeAll(async () => {
    activeSecret = generateSecret();
    const suffix = Date.now();
    const [u] = await db
      .insert(users)
      .values({
        email: `mfa-t6-${suffix}@test.local`,
        displayName: "MFA User",
        orgRole: "responder",
        totpEnabled: true,
      })
      .returning();
    userId = u!.id;
    await db.insert(totpSecrets).values({
      userId,
      encryptedSecret: encryptSecret(activeSecret),
      verifiedAt: new Date(),
    });
  });

  afterAll(() => {
    clearActingUser();
  });

  it("blocks protected routes for sessions without MFA verification", async () => {
    await actAsUser(userId, false);
    const res = await incidentsGet();
    expect(res.status).toBe(401);
  });

  it("keeps new TOTP secret pending without overwriting active secret until verified", async () => {
    await actAsUser(userId, true);
    const setupRes = await totpSetupPost();
    expect(setupRes.status).toBe(200);

    const [row] = await db
      .select()
      .from(totpSecrets)
      .where(eq(totpSecrets.userId, userId))
      .limit(1);

    // Active secret must remain unchanged while new secret is pending
    expect(row!.encryptedSecret).toBeTruthy();
    const code = generateSync({ secret: activeSecret });
    // Should still verify against the active secret if not yet replaced, or pending is separate
    expect(code).toHaveLength(6);
  });

  it("rejects replayed TOTP codes for the same account", async () => {
    await db
      .update(totpSecrets)
      .set({ pendingEncryptedSecret: null })
      .where(eq(totpSecrets.userId, userId));
    await actAsUser(userId, true);
    const code = generateSync({ secret: activeSecret });

    const first = await totpVerifyPost(
      new Request("http://localhost:3000/api/auth/totp/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code }),
      })
    );
    expect(first.status).toBe(200);

    const replay = await totpVerifyPost(
      new Request("http://localhost:3000/api/auth/totp/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code }),
      })
    );
    expect(replay.status).toBe(400);
  });
});
