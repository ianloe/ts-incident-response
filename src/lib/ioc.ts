import crypto from "node:crypto";

/**
 * Defangs URLs, domains, IPs, and email addresses for safe display in reports and UI.
 */
export function defangIoc(type: string, value: string): string {
  const trimmed = value.trim();
  if (type === "url") {
    return trimmed
      .replace(/^https:\/\//i, "hxxps://")
      .replace(/^http:\/\//i, "hxxp://")
      .replace(/\./g, "[.]");
  }
  if (type === "ipv4" || type === "domain") {
    return trimmed.replace(/\./g, "[.]");
  }
  if (type === "email") {
    return trimmed.replace(/@/g, "[@]").replace(/\./g, "[.]");
  }
  return trimmed;
}

export interface IocRecordForExport {
  id: string;
  type: string;
  value: string;
  defangedValue: string;
  tlpLevel: string;
  confidence: number;
  notes: string;
  createdAt: Date;
}

function csvCell(raw: string): string {
  const safe = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  return `"${safe.replace(/"/g, '""')}"`;
}

export function buildIocCsv(items: IocRecordForExport[]): string {
  const header = "id,type,value,defanged_value,tlp,confidence,notes,created_at";
  const rows = items.map((i) =>
    [
      csvCell(i.id),
      csvCell(i.type),
      csvCell(i.value),
      csvCell(i.defangedValue),
      csvCell(i.tlpLevel),
      csvCell(String(i.confidence)),
      csvCell(i.notes),
      csvCell(i.createdAt.toISOString()),
    ].join(",")
  );
  return [header, ...rows].join("\n");
}

function toStixPattern(type: string, value: string): string {
  switch (type) {
    case "ipv4":
      return `[ipv4-addr:value = '${value.replace(/'/g, "\\'")}']`;
    case "domain":
      return `[domain-name:value = '${value.replace(/'/g, "\\'")}']`;
    case "url":
      return `[url:value = '${value.replace(/'/g, "\\'")}']`;
    case "sha256":
      return `[file:hashes.'SHA-256' = '${value.replace(/'/g, "\\'")}']`;
    case "email":
      return `[email-addr:value = '${value.replace(/'/g, "\\'")}']`;
    default:
      return `[x-ir-command:value = '${value.replace(/'/g, "\\'")}']`;
  }
}

export function buildStix21Bundle(incidentRef: string, items: IocRecordForExport[]) {
  const objects = items.map((i) => ({
    type: "indicator",
    spec_version: "2.1",
    id: `indicator--${i.id}`,
    created: i.createdAt.toISOString(),
    modified: i.createdAt.toISOString(),
    name: `${incidentRef} ${i.type}: ${i.defangedValue}`,
    description: i.notes || undefined,
    pattern: toStixPattern(i.type, i.value),
    pattern_type: "stix",
    valid_from: i.createdAt.toISOString(),
    confidence: i.confidence,
    labels: [i.tlpLevel],
  }));

  return {
    type: "bundle",
    id: `bundle--${crypto.randomUUID()}`,
    objects,
  };
}
