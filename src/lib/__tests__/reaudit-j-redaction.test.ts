import { describe, expect, it } from "vitest";
import { redactSensitiveText } from "@/lib/ai-redact";

describe("Re-audit Task J: Additional secret formats in AI redaction", () => {
  it("redacts prose passwords, JSON secret fields, Basic auth headers, and DB connection strings", () => {
    const corpus = [
      "Password is Hunter2!",
      '{"password":"hunter2","api_key":"k-999"}',
      "Authorization: Basic dXNlcjpwYXNz",
      "postgres://admin:S3cretPw@db:5432/x",
    ].join("\n");

    const out = redactSensitiveText(corpus);
    expect(out).not.toContain("Hunter2!");
    expect(out).not.toContain("hunter2");
    expect(out).not.toContain("k-999");
    expect(out).not.toContain("dXNlcjpwYXNz");
    expect(out).not.toContain("S3cretPw");
  });
});
