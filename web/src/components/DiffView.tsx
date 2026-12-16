import { cn } from "../lib/cn";

function lineClass(line: string): string {
  if (line.startsWith("+++") || line.startsWith("---")) return "font-semibold text-muted";
  if (line.startsWith("@@")) return "text-accent";
  if (line.startsWith("+")) return "bg-ok-soft text-ok";
  if (line.startsWith("-")) return "bg-danger-soft text-danger";
  return "text-ink/80";
}

/** Unified diff of the nginx config, rendered as text with colored +/- lines. "" → "No nginx changes". */
export function DiffView({ diff, className }: { diff: string; className?: string }) {
  if (!diff.trim()) {
    return (
      <p className={cn("rounded-lg border border-dashed border-line px-3 py-4 text-center text-sm text-muted", className)}>
        No nginx changes. Saving only updates npme's own data.
      </p>
    );
  }
  const lines = diff.replace(/\n$/, "").split("\n");
  return (
    <div className={cn("max-h-[60vh] overflow-auto rounded-lg border border-line bg-canvas", className)}>
      <pre className="min-w-max py-2 font-mono text-[12.5px] leading-5" aria-label="nginx configuration changes">
        {lines.map((l, i) => (
          <div key={i} className={cn("px-3", lineClass(l))}>
            {l || " "}
          </div>
        ))}
      </pre>
    </div>
  );
}
