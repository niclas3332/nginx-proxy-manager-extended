import { LoaderCircle } from "lucide-react";
import { cn } from "../../lib/cn";

/** Progress of a share inside a save ("Sharing DNS credential … with …"); nothing while text is null. */
export function SharingProgress({ text, className }: { text: string | null; className?: string }) {
  if (!text) return null;
  return (
    <p role="status" className={cn("flex items-center gap-1.5 text-[13px] text-muted", className)}>
      <LoaderCircle className="size-4 shrink-0 animate-spin" aria-hidden />
      {text}
    </p>
  );
}

/** Note under a picker whose choice is a controller object that the save shares with the instance first. */
export function SharedOnSaveNote({ what, controllerName, instanceName }: { what: string; controllerName: string; instanceName: string }) {
  return (
    <p className="text-[13px] text-muted">
      This {what} is on {controllerName}. When you save, npme shares it with {instanceName}, waits for the copy and uses it. The copy is
      read-only and stays shared: change or stop sharing it on {controllerName}.
    </p>
  );
}
