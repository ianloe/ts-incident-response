import { describe, expect, it } from "vitest";
import "./test-helpers";
import { POST as authOptionsPost } from "@/app/api/auth/webauthn/auth-options/route";
import { POST as loginPost } from "@/app/api/auth/login/route";

describe("Item 5: PostgreSQL Rate Limiting & Anti-Enumeration", () => {
  it("does not enumerate registered credentials or account existence in auth-options", async () => {
    const res1 = await authOptionsPost(
      new Request("http://localhost:3000/api/auth/webauthn/auth-options", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "admin@ir-command.local" }),
      })
    );
    const res2 = await authOptionsPost(
      new Request("http://localhost:3000/api/auth/webauthn/auth-options", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "nonexistent-user-xyz@ir-command.local" }),
      })
    );
    const d1 = await res1.json();
    const d2 = await res2.json();

    expect(res1.status).toBe(200);
    expect(res2.status).toBe(200);
    expect(d1.options.allowCredentials ?? []).toHaveLength(0);
    expect(d2.options.allowCredentials ?? []).toHaveLength(0);
  });

  it("extracts client IP from X-Forwarded-For only when TRUSTED_PROXY_COUNT is set", async () => {
    const { extractClientIp } = await import("../rate-limit");
    const req = new Request("http://localhost:3000/api/auth/login", {
      headers: { "x-forwarded-for": "1.2.3.4, 10.0.0.1, 10.0.0.2" },
    });

    process.env.TRUSTED_PROXY_COUNT = "0";
    expect(extractClientIp(req)).toBe("direct");

    process.env.TRUSTED_PROXY_COUNT = "2";
    expect(extractClientIp(req)).toBe("10.0.0.1");
    delete process.env.TRUSTED_PROXY_COUNT;
  });

  it("locks out repeated failed logins in PostgreSQL with Retry-After", async () => {
    const uniqueEmail = `ratelimit-${Date.now()}@test.local`;
    let lastStatus = 200;
    for (let i = 0; i < 8; i++) {
      const res = await loginPost(
        new Request("http://localhost:3000/api/auth/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email: uniqueEmail, password: "wrong-password-123" }),
        })
      );
      lastStatus = res.status;
      if (res.status === 429) {
        expect(Number(res.headers.get("retry-after"))).toBeGreaterThan(0);
        break;
      }
    }
    expect(lastStatus).toBe(429);
  });
});
