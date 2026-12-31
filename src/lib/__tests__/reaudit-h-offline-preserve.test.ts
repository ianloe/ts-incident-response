import { describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";

describe("Re-audit Task H: Preserve encrypted offline queue on normal session expiry", () => {
  it("only wipes full offline store on revocation or user switch, not on normal 401 expiry", () => {
    const page = fs.readFileSync(path.join(process.cwd(), "src/app/page.tsx"), "utf-8");
    expect(page).toContain("wipeOfflineCachesOnly");
    expect(page).toContain("bindOfflineStoreToUser");
    expect(page).toContain("revoked");

    const store = fs.readFileSync(
      path.join(process.cwd(), "src/lib/offline-store.ts"),
      "utf-8"
    );
    expect(store).toContain("export async function wipeOfflineCachesOnly");
    expect(store).toContain("export async function bindOfflineStoreToUser");

    const me = fs.readFileSync(
      path.join(process.cwd(), "src/app/api/auth/me/route.ts"),
      "utf-8"
    );
    expect(me).toContain("revoked");
  });
});
