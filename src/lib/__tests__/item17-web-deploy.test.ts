import { describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { buildIocCsv } from "@/lib/ioc";

describe("Item 17: CSV formula escaping, CSP nonces, HSTS, health, compose, and secrets", () => {
  it("quotes CSV per RFC 4180 and prefixes formula-injection characters", () => {
    const csv = buildIocCsv([
      {
        id: "ioc-1",
        type: "domain",
        value: '=cmd|" /C calc"!A0',
        defangedValue: "+evil.com",
        tlpLevel: "TLP:AMBER",
        confidence: 90,
        notes: '@SUM(1+1), "quoted"\tline',
        createdAt: new Date("2026-12-31T00:00:00.000Z"),
      },
      {
        id: "ioc-2",
        type: "ip",
        value: "-1+1",
        defangedValue: "\t1.2.3.4",
        tlpLevel: "TLP:CLEAR",
        confidence: 50,
        notes: "\rformula",
        createdAt: new Date("2026-12-31T00:00:00.000Z"),
      },
    ]);

    expect(csv).toContain("\"'=cmd|\"\" /C calc\"\"!A0\"");
    expect(csv).toContain("\"'+evil.com\"");
    expect(csv).toContain("\"'@SUM(1+1), \"\"quoted\"\"\tline\"");
    expect(csv).toContain("\"'-1+1\"");
    expect(csv).toContain("\"'\t1.2.3.4\"");
    expect(csv).toContain("\"'\rformula\"");
  });

  it("sets CSP with nonces (no unsafe-inline in script-src) and HSTS in middleware", () => {
    const mw = fs.readFileSync(path.join(process.cwd(), "src/middleware.ts"), "utf-8");
    expect(mw).toContain("Content-Security-Policy");
    expect(mw).toContain("'nonce-");
    expect(mw).not.toMatch(/script-src[^\n]*'unsafe-inline'/);
    expect(mw).toContain("Strict-Transport-Security");

    const nextCfg = fs.readFileSync(path.join(process.cwd(), "next.config.ts"), "utf-8");
    expect(nextCfg).not.toContain("'unsafe-inline'");
  });

  it("does not leak database error messages in /api/health", () => {
    const health = fs.readFileSync(
      path.join(process.cwd(), "src/app/api/health/route.ts"),
      "utf-8"
    );
    expect(health).not.toContain("err.message");
  });

  it("binds compose DB/storage to 127.0.0.1, pins images, requires secrets, and removes SESSION_SECRET/arctic", () => {
    const compose = fs.readFileSync(path.join(process.cwd(), "docker-compose.yml"), "utf-8");
    expect(compose).toContain("127.0.0.1:");
    expect(compose).not.toContain(":latest");
    expect(compose).toContain(":?");

    const pkg = fs.readFileSync(path.join(process.cwd(), "package.json"), "utf-8");
    expect(pkg).not.toContain('"arctic"');

    const envEx = fs.readFileSync(path.join(process.cwd(), ".env.example"), "utf-8");
    expect(envEx).not.toContain("SESSION_SECRET");
    expect(envEx).not.toContain("rustfsadmin");

    const gitignore = fs.readFileSync(path.join(process.cwd(), ".gitignore"), "utf-8");
    expect(gitignore).toContain(".smbdelete*");
  });

  it("refuses placeholder secrets in production", async () => {
    const origEnv = process.env.NODE_ENV;
    const origKey = process.env.ENCRYPTION_KEY;
    (process.env as Record<string, string | undefined>).NODE_ENV = "production";
    process.env.ENCRYPTION_KEY = "REPLACE_WITH_64_HEX_ENCRYPTION_KEY";
    try {
      const { encryptSecret } = await import("@/lib/crypto");
      expect(() => encryptSecret("test")).toThrow(/placeholder|missing/i);
    } finally {
      (process.env as Record<string, string | undefined>).NODE_ENV = origEnv;
      process.env.ENCRYPTION_KEY = origKey;
    }
  });
});
