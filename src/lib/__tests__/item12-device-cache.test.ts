import { describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";

describe("Item 12: Device cache, non-extractable key, and no-store headers", () => {
  it("configures /api/ as NetworkOnly in sw.ts and deletes apis cache on activate", () => {
    const sw = fs.readFileSync(path.join(process.cwd(), "src/app/sw.ts"), "utf-8");
    expect(sw).toContain("NetworkOnly");
    expect(sw).toContain("/api/");
    expect(sw).toContain('caches.delete');
    expect(sw).toContain("apis");
  });

  it("stores a non-extractable CryptoKey in IndexedDB instead of localStorage", () => {
    const store = fs.readFileSync(
      path.join(process.cwd(), "src/lib/offline-store.ts"),
      "utf-8"
    );
    expect(store).not.toContain("localStorage.setItem(KEY_STORAGE");
    expect(store).not.toContain("exportKey(");
    expect(store).toContain("crypto_keys");
    expect(store).toMatch(/generateKey\([\s\S]*?false,/);
  });

  it("enforces Cache-Control: no-store on /api/ routes in middleware", () => {
    const mwPath = path.join(process.cwd(), "src/middleware.ts");
    expect(fs.existsSync(mwPath)).toBe(true);
    const mw = fs.readFileSync(mwPath, "utf-8");
    expect(mw).toContain("no-store");
  });
});
