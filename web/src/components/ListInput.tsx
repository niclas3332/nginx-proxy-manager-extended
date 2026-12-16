import { X } from "lucide-react";
import { useId, useState, type ClipboardEvent, type KeyboardEvent } from "react";
import { cn } from "../lib/cn";
import { fieldClass } from "./ui/input";

/**
 * List of short values as chips (domains, CIDRs). Enter, comma, space or leaving the field adds the typed value;
 * pasting "a.example.com, b.example.com" adds both; Backspace in the empty field removes the last chip.
 * <ListInput value={field.value} onChange={field.onChange} placeholder="example.com" />
 */
export function ListInput({
  value,
  onChange,
  placeholder,
  help,
  id,
  className,
  ...aria
}: {
  value: string[];
  onChange: (v: string[]) => void;
  placeholder?: string;
  /** Shown below the field when the ListInput is used without a FormField. */
  help?: string;
  id?: string;
  className?: string;
  "aria-labelledby"?: string;
  "aria-describedby"?: string;
  "aria-invalid"?: boolean;
  "aria-required"?: boolean;
}) {
  const [text, setText] = useState("");
  const helpId = `${useId()}-help`;
  const describedBy = [aria["aria-describedby"], help ? helpId : undefined].filter(Boolean).join(" ") || undefined;

  const add = (raw: string) => {
    const parts = raw.split(/[\s,]+/).map((p) => p.trim()).filter(Boolean);
    const next = [...value];
    for (const p of parts) if (!next.includes(p)) next.push(p);
    if (next.length !== value.length) onChange(next);
    setText("");
  };

  const onKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Enter" || e.key === "," || e.key === " ") {
      if (text.trim()) {
        e.preventDefault();
        add(text);
      } else if (e.key !== "Enter") {
        e.preventDefault();
      }
    } else if (e.key === "Backspace" && !text && value.length > 0) {
      onChange(value.slice(0, -1));
    }
  };

  const onPaste = (e: ClipboardEvent<HTMLInputElement>) => {
    const pasted = e.clipboardData.getData("text");
    if (/[\s,]/.test(pasted.trim())) {
      e.preventDefault();
      add(text + pasted);
    }
  };

  return (
    <div className={className}>
      <div
        className={cn(
          fieldClass,
          "flex min-h-9 flex-wrap items-center gap-1.5 px-1.5 py-1 focus-within:border-accent focus-within:outline-2 focus-within:outline-accent",
          aria["aria-invalid"] && "border-danger",
        )}
      >
        {value.map((v) => (
          <span key={v} className="inline-flex max-w-full items-center gap-1 rounded bg-raised py-0.5 pr-0.5 pl-2 font-mono text-[12.5px]">
            <span className="truncate">{v}</span>
            <button
              type="button"
              onClick={() => onChange(value.filter((x) => x !== v))}
              className="grid size-5 place-items-center rounded text-muted hover:bg-line hover:text-ink"
              aria-label={`Remove ${v}`}
            >
              <X className="size-3" />
            </button>
          </span>
        ))}
        <input
          id={id}
          value={text}
          onChange={(e) => setText(e.target.value)}
          onKeyDown={onKeyDown}
          onPaste={onPaste}
          onBlur={() => text.trim() && add(text)}
          placeholder={value.length === 0 ? placeholder : undefined}
          className="h-7 min-w-32 flex-1 bg-transparent px-1.5 font-mono text-[13px] outline-none placeholder:font-sans placeholder:text-muted/70"
          {...aria}
          aria-describedby={describedBy}
        />
      </div>
      {help && (
        <p id={helpId} className="mt-1.5 text-[13px] text-muted">
          {help}
        </p>
      )}
    </div>
  );
}
