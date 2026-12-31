import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { db } from "@/db";
import { aiInteractionLogs, auditLog, incidentMemberships, incidents, llmProviders, users } from "@/db/schema";
import { desc, eq } from "drizzle-orm";
import { actAsUser, clearActingUser } from "./test-helpers";
import { isPrivateIp, validateOutboundUrl } from "@/lib/ssrf";
import { PATCH as llmPatch, POST as llmPost } from "@/app/api/admin/llm/route";
import { POST as aiPost } from "@/app/api/incidents/[id]/ai/route";

describe("Item 16: SSRF, HTTPS enforcement, API key re-entry, limits, and route auditing", () => {
  let adminId = "";
  let icId = "";
  let incidentId = "";
  let providerId = "";

  beforeAll(async () => {
    const suffix = Date.now();
    const [adm] = await db
      .insert(users)
      .values({
        email: `item16-adm-${suffix}@example.com`,
        displayName: "Item16 Admin",
        passwordHash: "hash",
        orgRole: "administrator",
        totpEnabled: true,
      })
      .returning();
    adminId = adm!.id;

    const [ic] = await db
      .insert(users)
      .values({
        email: `item16-ic-${suffix}@example.com`,
        displayName: "Item16 IC",
        passwordHash: "hash",
        orgRole: "incident_commander",
        totpEnabled: true,
      })
      .returning();
    icId = ic!.id;

    const [inc] = await db
      .insert(incidents)
      .values({
        referenceCode: `INC-ITEM16-${suffix}`,
        title: "Item 16 LLM Limits",
        summary: "Test",
        severity: "sev2_high",
        tlpLevel: "TLP:AMBER",
        status: "active",
        aiEnabled: true,
        createdBy: icId,
      })
      .returning();
    incidentId = inc!.id;

    await db.insert(incidentMemberships).values({
      incidentId,
      userId: icId,
      role: "incident_commander",
      grantedBy: icId,
    });
  });

  afterAll(async () => {
    clearActingUser();
  });

  it("blocks IPv4-mapped IPv6, reserved ranges, and plain HTTP on public hosts", async () => {
    expect(isPrivateIp("::ffff:7f00:1")).toBe(true);
    expect(isPrivateIp("::ffff:169.254.169.254")).toBe(true);
    expect(isPrivateIp("198.51.100.1")).toBe(true);
    expect(isPrivateIp("240.0.0.1")).toBe(true);

    const httpPublic = await validateOutboundUrl("http://api.openai.com/v1", false);
    expect(httpPublic.ok).toBe(false);

    const httpPrivateAllowed = await validateOutboundUrl("http://localhost:11434/v1", true);
    expect(httpPrivateAllowed.ok).toBe(true);
  });

  it("requires API key re-entry when changing baseUrl of an existing provider", async () => {
    await actAsUser(adminId);
    const name = `Item16Provider-${Date.now()}`;

    const createRes = await llmPost(
      new Request("http://localhost:3000/api/admin/llm", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          preset: "openai",
          name,
          baseUrl: "https://api.openai.com/v1",
          apiStyle: "openai",
          apiKey: "sk-initial-key-123456",
          defaultModel: "gpt-4o-mini",
          isDefault: true,
        }),
      })
    );
    expect(createRes.status).toBe(201);
    const created = await createRes.json();
    providerId = created.provider.id;

    // Changing baseUrl without re-entering apiKey must fail (400)
    const changeUrlNoKey = await llmPost(
      new Request("http://localhost:3000/api/admin/llm", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          preset: "openai",
          name,
          baseUrl: "https://evil.example.com/v1",
          apiStyle: "openai",
          defaultModel: "gpt-4o-mini",
        }),
      })
    );
    expect(changeUrlNoKey.status).toBe(400);
  });

  it("audits feature routing changes on PATCH /api/admin/llm", async () => {
    await actAsUser(adminId);
    const res = await llmPatch(
      new Request("http://localhost:3000/api/admin/llm", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          featureKey: "summary",
          providerId,
          modelOverride: "gpt-4o-mini",
        }),
      })
    );
    expect(res.status).toBe(200);

    const [audit] = await db
      .select()
      .from(auditLog)
      .where(eq(auditLog.action, "admin.llm_feature_route_updated"))
      .orderBy(desc(auditLog.seq))
      .limit(1);
    expect(audit).toBeTruthy();
    expect(audit!.targetId).toBe("summary");
  });

  it("enforces daily token limit before invoking LLM", async () => {
    await db
      .update(llmProviders)
      .set({ dailyTokenLimit: 1000 })
      .where(eq(llmProviders.id, providerId));

    await db.insert(aiInteractionLogs).values({
      incidentId,
      userId: icId,
      providerId,
      featureKey: "summary",
      model: "gpt-4o-mini",
      promptSha256: "b".repeat(64),
      citedRecordIds: [],
      responseText: "Prior",
      tokensIn: 700,
      tokensOut: 500,
    });

    await actAsUser(icId);
    const previewRes = await aiPost(
      new Request(`http://localhost:3000/api/incidents/${incidentId}/ai`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mode: "preview",
          featureKey: "summary",
          prompt: "Summarise",
          redactSensitive: true,
        }),
      }),
      { params: Promise.resolve({ id: incidentId }) }
    );
    const previewData = await previewRes.json();

    const execRes = await aiPost(
      new Request(`http://localhost:3000/api/incidents/${incidentId}/ai`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mode: "execute",
          featureKey: "summary",
          prompt: "Summarise",
          redactSensitive: true,
          previewHash: previewData.preview.previewHash,
        }),
      }),
      { params: Promise.resolve({ id: incidentId }) }
    );
    expect(execRes.status).toBe(429);
  });
});
