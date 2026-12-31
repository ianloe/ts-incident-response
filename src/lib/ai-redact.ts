export interface RedactOptions {
  redactIps?: boolean;
}

/**
 * Redacts secrets and personal data by default before sending incident context to an LLM.
 * Preserves ISO dates/times, UUIDs, and incident/evidence record IDs.
 */
export function redactSensitiveText(input: string, options?: RedactOptions): string {
  const redactIps = options?.redactIps ?? true;
  const preserved: string[] = [];
  const hold = (match: string) => {
    const idx = preserved.length;
    preserved.push(match);
    return `__IR_PRESERVE_${idx}__`;
  };

  let out = input;

  // Preserve UUIDs, ISO-8601 timestamps/dates, and record IDs (e.g. INC-2026-0042, EV-0012)
  out = out.replace(
    /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi,
    hold
  );
  out = out.replace(
    /\b\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?\b/g,
    hold
  );
  out = out.replace(/\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b/g, hold);
  out = out.replace(/\b(?:INC|EV|IOC|TASK)-\d{2,4}(?:-\d+)*\b/g, hold);

  // PEM private keys
  out = out.replace(
    /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
    "[REDACTED_PRIVATE_KEY]"
  );

  // Database & service URLs with embedded credentials (e.g. postgres://user:pass@host)
  out = out.replace(
    /([a-z][a-z0-9+.-]*:\/\/[^:\s/@]+:)([^@\s]+)(@)/gi,
    "$1[REDACTED_SECRET]$3"
  );

  // JSON key/value passwords & secrets (e.g. {"password":"...","api_key":"..."})
  out = out.replace(
    /"(password|passwd|pwd|secret|api[_-]?key|api[_-]?secret|client[_-]?secret|access[_-]?token|refresh[_-]?token|auth[_-]?token|private[_-]?key|db[_-]?pass)"\s*:\s*"[^"\n]*"/gi,
    (_m, key: string) => `"${key}":"[REDACTED_SECRET]"`
  );

  // Key=value / key: value / prose ("Password is ...") passwords & secrets
  out = out.replace(
    /\b(password|passwd|pwd|secret|api[_-]?key|api[_-]?secret|client[_-]?secret|access[_-]?token|refresh[_-]?token|auth[_-]?token|private[_-]?key|db[_-]?pass|passphrase)(?:\s*([=:])\s*|\s+is\s+)(?:"[^"\n]+"|'[^'\n]+'|[^\s,;]+)/gi,
    (_m, key: string, sep?: string) => `${key}${sep ?? " is "}[REDACTED_SECRET]`
  );

  // Authorization Bearer / Basic / Digest / Token headers & JWTs
  out = out.replace(
    /\b(Bearer|Basic|Digest)\s+[A-Za-z0-9\-._~+/]+=*/gi,
    "$1 [REDACTED_TOKEN]"
  );
  out = out.replace(/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, "[REDACTED_JWT]");

  // Common cloud / API keys & tokens (OpenAI, Anthropic, Google, GitHub, AWS, Slack)
  out = out.replace(
    /\b(sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{10,})\b/g,
    "[REDACTED_API_KEY]"
  );

  // Singapore NRIC / FIN
  out = out.replace(/\b[STFGM]\d{7}[A-Z]\b/gi, "[REDACTED_NRIC]");

  // Email addresses
  out = out.replace(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g, "[REDACTED_EMAIL]");

  // Phone numbers (8+ digits with optional +/spaces/hyphens)
  out = out.replace(/(?<![\w-])(\+?\d[\d\s-]{7,15}\d)(?![\w-])/g, "[REDACTED_PHONE]");

  // IPv4 / IPv6 addresses (configurable)
  if (redactIps) {
    out = out.replace(/\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g, "[REDACTED_IP]");
    out = out.replace(/\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}\b/gi, "[REDACTED_IP]");
  }

  // Restore preserved dates, UUIDs, and record IDs
  out = out.replace(/__IR_PRESERVE_(\d+)__/g, (_m, idx: string) => preserved[Number(idx)] ?? "");

  return out;
}

/**
 * Strips any raw HTML tags from LLM output so it is never rendered as active HTML.
 */
export function sanitiseAiOutputText(raw: string): string {
  return raw.replace(/<[^>]*>/g, "");
}
