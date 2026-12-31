import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { llmFeatureRoutes, llmProviders } from "@/db/schema";
import { and, asc, eq } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { encryptSecret } from "@/lib/crypto";
import { appendAuditLog } from "@/lib/audit";
import { LLM_PRESETS } from "@/lib/llm-client";
import { validateOutboundUrl } from "@/lib/ssrf";

const upsertProviderSchema = z.object({
  preset: z.enum([
    "openrouter",
    "anthropic",
    "openai",
    "gemini",
    "agnes",
    "deepseek",
    "glm",
    "custom",
  ]),
  name: z.string().min(2).max(100),
  baseUrl: z.string().url(),
  apiStyle: z.enum(["openai", "anthropic"]),
  apiKey: z.string().optional(), // write-only; omit to keep existing key
  defaultModel: z.string().max(150).default(""),
  fallbackModel: z.string().max(150).default(""),
  allowPrivateNetwork: z.boolean().default(false),
  timeoutMs: z.number().int().min(1000).max(120_000).default(30_000),
  dailyTokenLimit: z.number().int().min(1000).default(500_000),
  dailySpendLimitUsd: z.string().default("25.00"),
  isDefault: z.boolean().default(false),
  isEnabled: z.boolean().default(true),
});

export async function GET() {
  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }
  if (user.orgRole !== "administrator") {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  const providers = await db
    .select()
    .from(llmProviders)
    .orderBy(asc(llmProviders.name));

  const routes = await db.select().from(llmFeatureRoutes);

  // Never send encryptedApiKey or plaintext API keys to the browser
  return NextResponse.json({
    presets: LLM_PRESETS,
    providers: providers.map((p) => ({
      id: p.id,
      preset: p.preset,
      name: p.name,
      baseUrl: p.baseUrl,
      apiStyle: p.apiStyle,
      hasApiKey: Boolean(p.encryptedApiKey),
      defaultModel: p.defaultModel,
      fallbackModel: p.fallbackModel,
      allowPrivateNetwork: p.allowPrivateNetwork,
      timeoutMs: p.timeoutMs,
      dailyTokenLimit: p.dailyTokenLimit,
      dailySpendLimitUsd: p.dailySpendLimitUsd,
      isDefault: p.isDefault,
      isEnabled: p.isEnabled,
    })),
    featureRoutes: routes,
  });
}

export async function POST(req: Request) {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }
  if (user.orgRole !== "administrator") {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  const body = await req.json().catch(() => null);
  const parsed = upsertProviderSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "Invalid LLM provider configuration", details: parsed.error.flatten() },
      { status: 400 }
    );
  }

  const data = parsed.data;
  const [existingProvider] = await db
    .select()
    .from(llmProviders)
    .where(
      and(
        eq(llmProviders.preset, data.preset),
        eq(llmProviders.name, data.name.trim())
      )
    )
    .limit(1);

  if (
    existingProvider?.encryptedApiKey &&
    (existingProvider.baseUrl !== data.baseUrl.trim() ||
      existingProvider.apiStyle !== data.apiStyle) &&
    (!data.apiKey || data.apiKey.trim().length === 0)
  ) {
    return NextResponse.json(
      { error: "Re-enter the API key when changing the provider or base URL." },
      { status: 400 }
    );
  }

  const ssrfCheck = await validateOutboundUrl(data.baseUrl, data.allowPrivateNetwork);
  if (!ssrfCheck.ok) {
    return NextResponse.json(
      { error: `SSRF protection blocked URL: ${ssrfCheck.reason}` },
      { status: 400 }
    );
  }

  if (data.isDefault) {
    await db.update(llmProviders).set({ isDefault: false });
  }

  const encryptedApiKey =
    data.apiKey && data.apiKey.trim().length > 0
      ? encryptSecret(data.apiKey.trim())
      : undefined;

  const [saved] = await db
    .insert(llmProviders)
    .values({
      preset: data.preset,
      name: data.name.trim(),
      baseUrl: data.baseUrl.trim(),
      apiStyle: data.apiStyle,
      encryptedApiKey: encryptedApiKey ?? null,
      defaultModel: data.defaultModel.trim(),
      fallbackModel: data.fallbackModel.trim(),
      allowPrivateNetwork: data.allowPrivateNetwork,
      timeoutMs: data.timeoutMs,
      dailyTokenLimit: data.dailyTokenLimit,
      dailySpendLimitUsd: data.dailySpendLimitUsd,
      isDefault: data.isDefault,
      isEnabled: data.isEnabled,
    })
    .onConflictDoUpdate({
      target: [llmProviders.preset, llmProviders.name],
      set: {
        baseUrl: data.baseUrl.trim(),
        apiStyle: data.apiStyle,
        ...(encryptedApiKey ? { encryptedApiKey } : {}),
        defaultModel: data.defaultModel.trim(),
        fallbackModel: data.fallbackModel.trim(),
        allowPrivateNetwork: data.allowPrivateNetwork,
        timeoutMs: data.timeoutMs,
        dailyTokenLimit: data.dailyTokenLimit,
        dailySpendLimitUsd: data.dailySpendLimitUsd,
        isDefault: data.isDefault,
        isEnabled: data.isEnabled,
        updatedAt: new Date(),
      },
    })
    .returning({
      id: llmProviders.id,
      preset: llmProviders.preset,
      name: llmProviders.name,
      baseUrl: llmProviders.baseUrl,
      isDefault: llmProviders.isDefault,
    });

  await appendAuditLog({
    actorId: user.id,
    action: "admin.llm_provider_saved",
    targetType: "llm_provider",
    targetId: saved!.id,
    payload: { preset: saved!.preset, allowPrivateNetwork: data.allowPrivateNetwork },
  });

  return NextResponse.json({ provider: saved }, { status: 201 });
}

export async function PATCH(req: Request) {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const user = await getCurrentUser();
  if (!user || user.orgRole !== "administrator") {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  const body = await req.json().catch(() => null);
  const schema = z.object({
    featureKey: z.enum([
      "next_steps",
      "summary",
      "notification_draft",
      "ioc_mitre",
      "gap_analysis",
      "chat",
    ]),
    providerId: z.string().uuid().nullable(),
    modelOverride: z.string().max(150).default(""),
  });
  const parsed = schema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid feature route" }, { status: 400 });
  }

  const [route] = await db
    .insert(llmFeatureRoutes)
    .values({
      featureKey: parsed.data.featureKey,
      providerId: parsed.data.providerId,
      modelOverride: parsed.data.modelOverride,
    })
    .onConflictDoUpdate({
      target: llmFeatureRoutes.featureKey,
      set: {
        providerId: parsed.data.providerId,
        modelOverride: parsed.data.modelOverride,
        updatedAt: new Date(),
      },
    })
    .returning();

  await appendAuditLog({
    actorId: user.id,
    action: "admin.llm_feature_route_updated",
    targetType: "llm_feature_route",
    targetId: parsed.data.featureKey,
    payload: {
      providerId: parsed.data.providerId,
      modelOverride: parsed.data.modelOverride,
    },
  });

  return NextResponse.json({ route });
}

export async function DELETE(req: Request) {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }
  if (user.orgRole !== "administrator") {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  const body = await req.json().catch(() => null);
  const url = new URL(req.url);
  const candidateId = body?.providerId ?? url.searchParams.get("providerId");
  const parsed = z.object({ providerId: z.string().uuid() }).safeParse({ providerId: candidateId });
  if (!parsed.success) {
    return NextResponse.json({ error: "providerId required" }, { status: 400 });
  }

  const { providerId } = parsed.data;
  await db
    .update(llmFeatureRoutes)
    .set({ providerId: null, updatedAt: new Date() })
    .where(eq(llmFeatureRoutes.providerId, providerId));

  const [deleted] = await db
    .delete(llmProviders)
    .where(eq(llmProviders.id, providerId))
    .returning({
      id: llmProviders.id,
      name: llmProviders.name,
      preset: llmProviders.preset,
    });

  if (!deleted) {
    return NextResponse.json({ error: "Provider not found" }, { status: 404 });
  }

  await appendAuditLog({
    actorId: user.id,
    action: "admin.llm_provider_deleted",
    targetType: "llm_provider",
    targetId: deleted.id,
    payload: { name: deleted.name, preset: deleted.preset },
  });

  return NextResponse.json({ ok: true, deletedId: deleted.id });
}
