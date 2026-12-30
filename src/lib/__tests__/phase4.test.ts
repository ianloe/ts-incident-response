import { describe, expect, it } from "vitest";
import { isPrivateIp, validateOutboundUrl } from "../ssrf";

describe("Phase 4 SSRF Protection & Webhook Validation", () => {
  it("blocks private, loopback, and cloud metadata IP addresses", () => {
    expect(isPrivateIp("127.0.0.1")).toBe(true);
    expect(isPrivateIp("10.0.0.5")).toBe(true);
    expect(isPrivateIp("172.16.0.1")).toBe(true);
    expect(isPrivateIp("192.168.1.10")).toBe(true);
    expect(isPrivateIp("169.254.169.254")).toBe(true);
    expect(isPrivateIp("::1")).toBe(true);
    expect(isPrivateIp("8.8.8.8")).toBe(false);
  });

  it("rejects localhost and metadata URLs unless explicitly allowlisted", async () => {
    const blockedLocal = await validateOutboundUrl("http://localhost:11434/api/tags", false);
    expect(blockedLocal.ok).toBe(false);

    const blockedMeta = await validateOutboundUrl("http://169.254.169.254/latest/meta-data/", false);
    expect(blockedMeta.ok).toBe(false);

    const allowedLocal = await validateOutboundUrl("http://localhost:11434/api/tags", true);
    expect(allowedLocal.ok).toBe(true);
  });
});
