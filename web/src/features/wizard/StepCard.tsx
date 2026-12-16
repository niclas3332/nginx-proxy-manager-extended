import type { ReactNode } from "react";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { cn } from "../../lib/cn";

/** One wizard step: title, a plain-language reason for the step, and its content. */
export function StepCard({ title, why, children }: { title: string; why: ReactNode; children: ReactNode }) {
  return (
    <Card>
      <CardHeader
        title={title}
        description={
          <>
            <span className="font-medium text-ink">Why: </span>
            {why}
          </>
        }
      />
      <CardContent className="space-y-5">{children}</CardContent>
    </Card>
  );
}

/** A result or hint inside a step. tone ok = green, warn = amber, neutral = grey. */
export function Note({ tone = "neutral", className, children }: { tone?: "ok" | "warn" | "neutral"; className?: string; children: ReactNode }) {
  return (
    <div
      className={cn(
        "space-y-1.5 rounded-lg px-3.5 py-3 text-sm",
        tone === "ok" && "bg-ok-soft",
        tone === "warn" && "bg-warn-soft",
        tone === "neutral" && "bg-raised",
        className,
      )}
    >
      {children}
    </div>
  );
}

/** Domains, addresses and commands inside step texts. */
export function Mono({ children }: { children: ReactNode }) {
  return <span className="font-mono text-[13px]">{children}</span>;
}
