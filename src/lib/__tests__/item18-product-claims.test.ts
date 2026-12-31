import { afterAll, beforeAll, describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { db } from "@/db";
import { users } from "@/db/schema";
import { actAsUser, clearActingUser } from "./test-helpers";
import { enqueueOfflineAction } from "@/lib/offline-store";

describe("Item 18: Dockerfile/Compose, offline file queue, notification admin, and OIDC alignment", () => {
  let adminId = "";
  let responderId = "";

  beforeAll(async () => {
    const suffix = Date.now();
    const [adm] = await db
      .insert(users)
      .values({
        email: `item18-adm-${suffix}@example.com`,
        displayName: "Item18 Admin",
        passwordHash: "hash",
        orgRole: "administrator",
        totpEnabled: true,
      })
      .returning();
    adminId = adm!.id;

    const [resp] = await db
      .insert(users)
      .values({
        email: `item18-resp-${suffix}@example.com`,
        displayName: "Item18 Responder",
        passwordHash: "hash",
        orgRole: "responder",
        totpEnabled: true,
      })
      .returning();
    responderId = resp!.id;
  });

  afterAll(async () => {
    clearActingUser();
  });

  it("fixes Dockerfile COPY and defines migrate and app services in docker-compose.yml", () => {
    const df = fs.readFileSync(path.join(process.cwd(), "Dockerfile"), "utf-8");
    expect(df).not.toContain("2>/dev/null");
    expect(df).toContain("COPY --from=builder");

    const compose = fs.readFileSync(path.join(process.cwd(), "docker-compose.yml"), "utf-8");
    expect(compose).toContain("migrate:");
    expect(compose).toContain("app:");
  });

  it("preserves original time and sha256 hash when queuing offline file evidence", async () => {
    const rawBytes = new TextEncoder().encode("offline-evidence-bytes");
    const item = await enqueueOfflineAction({
      url: "/api/incidents/test-id/evidence",
      method: "POST",
      payload: { type: "digital", title: "Offline log" },
      rawBytesForHash: rawBytes,
      fileMeta: { name: "log.txt", type: "text/plain" },
    });

    expect(item.capturedAtClient).toBeTruthy();
    expect(item.sha256AtCapture).toMatch(/^[a-f0-9]{64}$/);
    expect(item.file?.name).toBe("log.txt");
    expect(item.file?.base64).toBe(Buffer.from(rawBytes).toString("base64"));
  });

  it("provides administrator notification channel CRUD with SSRF protection", async () => {
    const mod = await import("@/app/api/admin/notifications/route");

    await actAsUser(responderId);
    const forbidden = await mod.GET();
    expect(forbidden.status).toBe(403);

    await actAsUser(adminId);
    const ssrfBlocked = await mod.POST(
      new Request("http://localhost:3000/api/admin/notifications", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: "Metadata hook",
          kind: "webhook",
          endpointUrl: "http://169.254.169.254/latest/meta-data",
          allowPrivateNetwork: false,
        }),
      })
    );
    expect(ssrfBlocked.status).toBe(400);

    const created = await mod.POST(
      new Request("http://localhost:3000/api/admin/notifications", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: `SOC Webhook ${Date.now()}`,
          kind: "webhook",
          endpointUrl: "https://hooks.slack.com/services/T00/B00/XXX",
          allowPrivateNetwork: false,
        }),
      })
    );
    expect(created.status).toBe(201);
  });

  it("removes unimplemented OIDC claims from README.md", () => {
    const readme = fs.readFileSync(path.join(process.cwd(), "README.md"), "utf-8");
    expect(readme.toLowerCase()).not.toContain("oidc");
  });
});
