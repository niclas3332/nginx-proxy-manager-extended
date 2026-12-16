import { Check, CircleAlert, Copy } from "lucide-react";
import { useEffect, useState } from "react";
import { cn } from "../lib/cn";
import { toast } from "./ui/toast";

/**
 * Copies value to the clipboard: <CopyButton value={secret} label="Copy secret" />
 * The clipboard is missing on plain HTTP (not a secure context) and writing can be refused. Then onFail runs (show a
 * hint, select the text); without onFail a toast asks to copy by hand.
 */
export function CopyButton({
  value,
  label = "Copy",
  className,
  onCopied,
  onFail,
}: {
  value: string;
  label?: string;
  className?: string;
  onCopied?: () => void;
  onFail?: () => void;
}) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  useEffect(() => {
    if (state === "idle") return;
    const t = setTimeout(() => setState("idle"), state === "copied" ? 1500 : 4000);
    return () => clearTimeout(t);
  }, [state]);

  const copy = async () => {
    try {
      if (!navigator.clipboard?.writeText) throw new Error("clipboard not available");
      await navigator.clipboard.writeText(value);
      setState("copied");
      onCopied?.();
    } catch {
      setState("failed");
      if (onFail) onFail();
      else toast({ title: "Could not copy", description: "Select the text and copy it by hand.", tone: "danger" });
    }
  };

  const text = state === "copied" ? "Copied" : state === "failed" ? "Could not copy" : label;
  return (
    <button
      type="button"
      onClick={copy}
      className={cn("grid size-8 shrink-0 place-items-center rounded-md text-muted hover:bg-raised hover:text-ink", className)}
      aria-label={text}
      title={text}
    >
      {state === "copied" ? (
        <Check className="size-4 text-ok" />
      ) : state === "failed" ? (
        <CircleAlert className="size-4 text-danger" />
      ) : (
        <Copy className="size-4" />
      )}
    </button>
  );
}
