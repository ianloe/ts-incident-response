import { db } from "@/db";
import { notificationChannels, notificationsLog } from "@/db/schema";
import { eq } from "drizzle-orm";
import { decryptSecret, hmacSha256Hex } from "./crypto";
import { pinnedFetch, validateOutboundUrl } from "./ssrf";

export async function dispatchIncidentNotification(params: {
  incidentId: string;
  eventType: string;
  summary: string;
  referenceCode: string;
  severity: string;
}) {
  const channels = await db
    .select()
    .from(notificationChannels)
    .where(eq(notificationChannels.isEnabled, true));

  for (const ch of channels) {
    const check = await validateOutboundUrl(ch.endpointUrl, ch.allowPrivateNetwork);
    if (!check.ok) {
      await db.insert(notificationsLog).values({
        incidentId: params.incidentId,
        channelId: ch.id,
        eventType: params.eventType,
        status: "blocked_ssrf",
        detail: check.reason,
      });
      continue;
    }

    const payloadObj =
      ch.kind === "slack"
        ? { text: `[${params.referenceCode}] (${params.severity}) ${params.summary}` }
        : ch.kind === "teams"
          ? { title: `IR Command: ${params.referenceCode}`, text: params.summary }
          : {
              eventType: params.eventType,
              referenceCode: params.referenceCode,
              severity: params.severity,
              summary: params.summary,
              sentAtUtc: new Date().toISOString(),
            };

    const bodyStr = JSON.stringify(payloadObj);
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (ch.encryptedSecret) {
      const secret = decryptSecret(ch.encryptedSecret);
      headers["X-IR-Signature"] = hmacSha256Hex(bodyStr, secret);
    }

    try {
      const res = await pinnedFetch(
        check.url.toString(),
        {
          method: "POST",
          headers,
          body: bodyStr,
          timeoutMs: 8000,
        },
        ch.allowPrivateNetwork
      );
      await db.insert(notificationsLog).values({
        incidentId: params.incidentId,
        channelId: ch.id,
        eventType: params.eventType,
        status: res.ok ? "sent" : "failed",
        detail: `HTTP ${res.status}`,
      });
    } catch (err) {
      await db.insert(notificationsLog).values({
        incidentId: params.incidentId,
        channelId: ch.id,
        eventType: params.eventType,
        status: "failed",
        detail: err instanceof Error ? err.message : "Dispatch failed",
      });
    }
  }
}
