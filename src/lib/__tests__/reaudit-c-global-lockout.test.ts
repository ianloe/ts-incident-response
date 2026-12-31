import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { db } from "@/db";
import { users } from "@/db/schema";
import { hash } from "@node-rs/argon2";
import { POST as loginPost } from "@/app/api/auth/login/route";

vi.mock("next/headers", () => ({
  cookies: async () => ({
    get: () => undefined,
    set: () => {},
    delete: () => {},
  }),
  headers: async () => new Headers({ host: "localhost:3000", origin: "http://localhost:3000" }),
}));

describe("Re-audit Task C: No global lockout when TRUSTED_PROXY_COUNT is unset", () => {
  let validEmail = "";
  const validPass = "ValidUserPass1234!";
  const origTrusted = process.env.TRUSTED_PROXY_COUNT;

  beforeAll(async () => {
    delete process.env.TRUSTED_PROXY_COUNT;
    validEmail = `reaudit-c-valid-${Date.now()}@test.local`;
    await db.insert(users).values({
      email: validEmail,
      displayName: "Valid User C",
      passwordHash: await hash(validPass),
      orgRole: "responder",
      totpEnabled: false,
    });
  });

  afterAll(() => {
    if (origTrusted === undefined) delete process.env.TRUSTED_PROXY_COUNT;
    else process.env.TRUSTED_PROXY_COUNT = origTrusted;
  });

  it("does not lock out a valid user after 16 junk logins for another account when TRUSTED_PROXY_COUNT is unset", async () => {
    for (let i = 0; i < 16; i++) {
      await loginPost(
        new Request("http://localhost:3000/api/auth/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            email: `junk-target-${Date.now()}@test.local`,
            password: "WrongPassword123!",
          }),
        })
      );
    }

    const validRes = await loginPost(
      new Request("http://localhost:3000/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: validEmail, password: validPass }),
      })
    );
    expect(validRes.status).toBe(200);
  });
});
