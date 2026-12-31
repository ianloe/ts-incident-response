import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import {
  aiInteractionLogs,
  evidenceItems,
  iocs,
  llmFeatureRoutes,
  llmProviders,
  timelineEntries,
} from "@/db/schema";
import { and, desc, eq, gte, sql } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { requireIncidentCapability, roleHasCapability } from "@/lib/rbac";
import { decryptSecret, sha256Hex } from "@/lib/crypto";
import { redactSensitiveText } from "@/lib/ai-redact";
import { invokeAdvisoryLlm } from "@/lib/llm-client";
import { appendAuditLog } from "@/lib/audit";

const aiRequestSchema = z.object({
  mode: z.enum(["preview", "execute"]),
  featureKey: z.enum([
    "next_steps",
    "summary",
    "notification_draft",
    "ioc_mitre",
    "gap_analysis",
    "chat",
  ]),
  prompt: z.string().min(2).max(2000),
  redactSensitive: z.boolean().default(true),
  previewHash: z.string().regex(/^[a-f0-9]{64}$/).optional(),
});

const acceptSchema = z.object({
  interactionId: z.string().uuid(),
});

const FEATURE_INSTRUCTIONS: Record<string, string> = {
  next_steps:
    "Suggest prioritised next response steps aligned to the incident's current phase and framework.",
  summary:
    "Draft a concise shift handover or executive summary citing record IDs.",
  notification_draft:
    "Draft a regulator, customer, or staff notification template for human review.",
  ioc_mitre:
    "Extract potential indicators of compromise and suggest candidate MITRE ATT&CK techniques.",
  gap_analysis:
    "Identify timeline gaps, missing volatile evidence, or unaddressed containment steps.",
  chat: "Answer the responder's question strictly using the provided incident context.",
};

export async function GET(
  _req: Request,
  context: { params: Promise<{ id: string }> }
) {
  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }

  const { id } = await context.params;
  const authz = await requireIncidentCapability(user.id, id, "incident:view");
  if ("error" in authz) {
    return NextResponse.json(
      { error: authz.error === "not_found" ? "Not found" : "Forbidden" },
      { status: authz.error === "not_found" ? 404 : 403 }
    );
  }

  const logs = await db
    .select()
    .from(aiInteractionLogs)
    .where(eq(aiInteractionLogs.incidentId, id))
    .orderBy(desc(aiInteractionLogs.createdAt));

  return NextResponse.json({
    aiEnabled: authz.incident.aiEnabled,
    interactions: logs,
  });
}

export async function POST(
  req: Request,
  context: { params: Promise<{ id: string }> }
) {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }

  const { id } = await context.params;
  const authz = await requireIncidentCapability(user.id, id, "ai:use");
  if ("error" in authz) {
    return NextResponse.json(
      { error: authz.error === "not_found" ? "Not found" : "Forbidden" },
      { status: authz.error === "not_found" ? 404 : 403 }
    );
  }

  if (!authz.incident.aiEnabled) {
    return NextResponse.json(
      { error: "External AI assistance is disabled for this incident." },
      { status: 403 }
    );
  }

  const body = await req.json().catch(() => null);
  const parsed = aiRequestSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid AI request payload" }, { status: 400 });
  }

  if (!parsed.data.redactSensitive) {
    if (authz.incident.isRestricted) {
      return NextResponse.json(
        { error: "Restricted incidents cannot disable AI redaction." },
        { status: 403 }
      );
    }
    if (!roleHasCapability(authz.effectiveRole, "ai:configure_incident")) {
      return NextResponse.json(
        { error: "Forbidden: ai:configure_incident capability is required to disable redaction." },
        { status: 403 }
      );
    }
    await appendAuditLog({
      incidentId: id,
      actorId: user.id,
      action: "ai.redaction_disabled",
      targetType: "incident",
      targetId: id,
      payload: { featureKey: parsed.data.featureKey, mode: parsed.data.mode },
    });
  }

  const [tlRows, evRows, iocRows] = await Promise.all([
    db
      .select({ id: timelineEntries.id, summary: timelineEntries.summary, eventTime: timelineEntries.eventTime })
      .from(timelineEntries)
      .where(eq(timelineEntries.incidentId, id))
      .limit(20),
    db
      .select({ id: evidenceItems.id, tagNumber: evidenceItems.tagNumber, title: evidenceItems.title })
      .from(evidenceItems)
      .where(eq(evidenceItems.incidentId, id))
      .limit(20),
    db
      .select({ id: iocs.id, type: iocs.type, defangedValue: iocs.defangedValue })
      .from(iocs)
      .where(eq(iocs.incidentId, id))
      .limit(20),
  ]);

  const citedRecordIds = [
    authz.incident.id,
    ...tlRows.map((t) => t.id),
    ...evRows.map((e) => e.id),
    ...iocRows.map((i) => i.id),
  ];

  const rawContext = [
    `Incident ${authz.incident.referenceCode} (${authz.incident.severity}, phase=${authz.incident.currentPhase})`,
    `Title: ${authz.incident.title}`,
    `Summary: ${authz.incident.summary}`,
    `Timeline (${tlRows.length}): ${tlRows.map((t) => `[${t.id}] ${t.eventTime.toISOString()} ${t.summary}`).join("; ")}`,
    `Evidence (${evRows.length}): ${evRows.map((e) => `[${e.id}] ${e.tagNumber}: ${e.title}`).join("; ")}`,
    `IOCs (${iocRows.length}): ${iocRows.map((i) => `[${i.id}] ${i.type}=${i.defangedValue}`).join("; ")}`,
  ].join("\n");

  const finalContext = parsed.data.redactSensitive
    ? redactSensitiveText(rawContext)
    : rawContext;
  const finalPrompt = `${FEATURE_INSTRUCTIONS[parsed.data.featureKey]}\n\nResponder request: ${
    parsed.data.redactSensitive ? redactSensitiveText(parsed.data.prompt) : parsed.data.prompt
  }`;

  const previewHash = sha256Hex(
    JSON.stringify({
      featureKey: parsed.data.featureKey,
      prompt: finalPrompt,
      untrustedContext: finalContext,
      redacted: parsed.data.redactSensitive,
    })
  );

  if (parsed.data.mode === "preview") {
    return NextResponse.json({
      preview: {
        featureKey: parsed.data.featureKey,
        prompt: finalPrompt,
        untrustedContext: finalContext,
        citedRecordIds,
        redacted: parsed.data.redactSensitive,
        previewHash,
      },
    });
  }

  if (!parsed.data.previewHash || parsed.data.previewHash !== previewHash) {
    return NextResponse.json(
      { error: "Preview hash missing or does not match the current context. Run preview again." },
      { status: 400 }
    );
  }

  // Resolve provider and model
  const [route] = await db
    .select()
    .from(llmFeatureRoutes)
    .where(eq(llmFeatureRoutes.featureKey, parsed.data.featureKey))
    .limit(1);

  const [provider] = route?.providerId
    ? await db.select().from(llmProviders).where(eq(llmProviders.id, route.providerId)).limit(1)
    : await db.select().from(llmProviders).where(eq(llmProviders.isDefault, true)).limit(1);

  if (!provider || !provider.isEnabled) {
    return NextResponse.json(
      { error: "No enabled LLM provider configured. Configure one in the LLM Admin panel." },
      { status: 503 }
    );
  }

  const model = (route?.modelOverride || provider.defaultModel).trim();
  if (!model) {
    return NextResponse.json(
      { error: "No model configured for this provider." },
      { status: 400 }
    );
  }

  const startOfUtcDay = new Date();
  startOfUtcDay.setUTCHours(0, 0, 0, 0);
  const [usage] = await db
    .select({
      totalTokens: sql<number>`coalesce(sum(${aiInteractionLogs.tokensIn} + ${aiInteractionLogs.tokensOut}), 0)::int`,
    })
    .from(aiInteractionLogs)
    .where(
      and(
        eq(aiInteractionLogs.providerId, provider.id),
        gte(aiInteractionLogs.createdAt, startOfUtcDay)
      )
    );

  const usedTokensToday = usage?.totalTokens ?? 0;
  if (usedTokensToday >= provider.dailyTokenLimit) {
    return NextResponse.json(
      { error: "Daily token limit reached for this LLM provider." },
      { status: 429 }
    );
  }
  const estimatedSpendUsd = usedTokensToday * 0.000015;
  const spendLimit = Number(provider.dailySpendLimitUsd);
  if (Number.isFinite(spendLimit) && estimatedSpendUsd >= spendLimit) {
    return NextResponse.json(
      { error: "Daily spend limit reached for this LLM provider." },
      { status: 429 }
    );
  }

  const apiKey = provider.encryptedApiKey ? decryptSecret(provider.encryptedApiKey) : null;
  const apiStyle = provider.apiStyle === "anthropic" ? "anthropic" : "openai";

  let result = await invokeAdvisoryLlm({
    baseUrl: provider.baseUrl,
    apiStyle,
    apiKey,
    model,
    allowPrivateNetwork: provider.allowPrivateNetwork,
    timeoutMs: provider.timeoutMs,
    userPrompt: finalPrompt,
    untrustedContext: finalContext,
  });

  let usedModel = model;
  if (!result.ok && provider.fallbackModel) {
    usedModel = provider.fallbackModel;
    result = await invokeAdvisoryLlm({
      baseUrl: provider.baseUrl,
      apiStyle,
      apiKey,
      model: usedModel,
      allowPrivateNetwork: provider.allowPrivateNetwork,
      timeoutMs: provider.timeoutMs,
      userPrompt: finalPrompt,
      untrustedContext: finalContext,
    });
  }

  if (!result.ok) {
    return NextResponse.json({ error: result.error }, { status: 502 });
  }

  const promptSha256 = sha256Hex(`${finalPrompt}\n${finalContext}`);
  const [logged] = await db
    .insert(aiInteractionLogs)
    .values({
      incidentId: id,
      userId: user.id,
      providerId: provider.id,
      featureKey: parsed.data.featureKey,
      model: usedModel,
      promptSha256,
      citedRecordIds,
      responseText: result.text,
      tokensIn: result.tokensIn,
      tokensOut: result.tokensOut,
      acceptedByUser: false,
    })
    .returning();

  await appendAuditLog({
    incidentId: id,
    actorId: user.id,
    action: "ai.advisory_generated",
    targetType: "ai_interaction",
    targetId: logged!.id,
    payload: {
      providerId: provider.id,
      model: usedModel,
      promptSha256,
      tokensIn: result.tokensIn,
      tokensOut: result.tokensOut,
    },
  });

  return NextResponse.json({
    advisoryLabel: "AI ADVISORY - Requires human verification before entering record",
    interaction: logged,
  });
}

export async function PATCH(
  req: Request,
  context: { params: Promise<{ id: string }> }
) {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }

  const { id } = await context.params;
  const authz = await requireIncidentCapability(user.id, id, "incident:edit");
  if ("error" in authz) {
    return NextResponse.json(
      { error: authz.error === "not_found" ? "Not found" : "Forbidden" },
      { status: authz.error === "not_found" ? 404 : 403 }
    );
  }

  const body = await req.json().catch(() => null);
  const parsed = acceptSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "interactionId required" }, { status: 400 });
  }

  const [updated] = await db
    .update(aiInteractionLogs)
    .set({ acceptedByUser: true, acceptedAt: new Date() })
    .where(
      and(
        eq(aiInteractionLogs.id, parsed.data.interactionId),
        eq(aiInteractionLogs.incidentId, id)
      )
    )
    .returning();

  if (!updated) {
    return NextResponse.json({ error: "Interaction not found" }, { status: 404 });
  }

  await appendAuditLog({
    incidentId: id,
    actorId: user.id,
    action: "ai.advisory_accepted",
    targetType: "ai_interaction",
    targetId: updated.id,
  });

  return NextResponse.json({ interaction: updated });
}
