import { Badge, type BadgeTone } from "../../components/ui/badge";

const tones: Record<string, BadgeTone> = {
  succeeded: "ok",
  failed: "danger",
  running: "accent",
  queued: "accent",
  cancelled: "neutral",
  superseded: "neutral",
};
const labels: Record<string, string> = {
  succeeded: "Succeeded",
  failed: "Failed",
  running: "Running",
  queued: "Queued",
  cancelled: "Cancelled",
  superseded: "Superseded",
};

/** Status of a build; a failed build also names its stage. */
export function BuildStatusBadge({
  status,
  stage,
}: {
  status: string;
  stage?: string;
}) {
  return (
    <>
      <Badge tone={tones[status] ?? "neutral"}>
        {labels[status] ?? status}
      </Badge>
      {status === "failed" && stage && (
        <span className="ml-1.5 text-[13px] text-muted">at {stage}</span>
      )}
    </>
  );
}
