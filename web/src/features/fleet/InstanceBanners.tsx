import { CloudOff } from "lucide-react";
import type { ListInstance } from "./merge";
import { bannerLines } from "./model";

/**
 * Lines above a merged list for every instance whose data is missing, old or read-only (bannerLines). what names the
 * data in the texts ("hosts"). Renders nothing without a fleet (instances null) or when every instance is fine.
 */
export function InstanceBanners({ instances, what }: { instances: ListInstance[] | null; what: string }) {
  if (!instances) return null;
  const lines = bannerLines(instances, what);
  if (lines.length === 0) return null;
  return (
    <div role="status" className="mb-4 space-y-1 rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-2.5 text-[13px]">
      {lines.map((line, i) => (
        // Two instances may carry the same name, so the lines are keyed by position (the list is rebuilt as a whole).
        <p key={i} className="flex gap-2">
          <CloudOff className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden />
          <span>{line}</span>
        </p>
      ))}
    </div>
  );
}
