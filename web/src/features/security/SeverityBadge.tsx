import { Badge, type BadgeTone } from "../../components/ui/badge";
import { asSeverity, severityTone, type Severity } from "./model";

const tones: Record<ReturnType<typeof severityTone>, BadgeTone> = { bad: "danger", warn: "warn", muted: "neutral" };

/** Tone of a Badge for a severity. */
export const severityBadgeTone = (s: Severity): BadgeTone => tones[severityTone(s)];

const labels: Record<Severity, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", unknown: "Unknown" };

export const severityLabel = (s: Severity) => labels[s];

/** <SeverityBadge severity="high" /> or with a count: "2 High". */
export function SeverityBadge({ severity, count }: { severity: string; count?: number }) {
  const s = asSeverity(severity);
  return (
    <Badge tone={severityBadgeTone(s)} dot>
      {count !== undefined && `${count} `}
      {labels[s]}
    </Badge>
  );
}
