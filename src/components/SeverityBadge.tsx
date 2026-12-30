import React from "react";
import { AlertOctagon, AlertTriangle, Info, ShieldAlert } from "lucide-react";

const SEVERITY_CONFIG: Record<
  string,
  { label: string; classes: string; Icon: React.ComponentType<{ className?: string }> }
> = {
  sev1_critical: {
    label: "SEV 1: Critical",
    classes: "border-red-500 bg-red-950/80 text-red-200",
    Icon: AlertOctagon,
  },
  sev2_high: {
    label: "SEV 2: High",
    classes: "border-orange-500 bg-orange-950/80 text-orange-200",
    Icon: ShieldAlert,
  },
  sev3_medium: {
    label: "SEV 3: Medium",
    classes: "border-amber-500 bg-amber-950/80 text-amber-200",
    Icon: AlertTriangle,
  },
  sev4_low: {
    label: "SEV 4: Low",
    classes: "border-sky-500 bg-sky-950/80 text-sky-200",
    Icon: Info,
  },
};

export function SeverityBadge({ severity }: { severity: string }) {
  const cfg = SEVERITY_CONFIG[severity] ?? SEVERITY_CONFIG.sev3_medium!;
  const Icon = cfg.Icon;
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-xs font-semibold ${cfg.classes}`}
    >
      <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      <span>{cfg.label}</span>
    </span>
  );
}
