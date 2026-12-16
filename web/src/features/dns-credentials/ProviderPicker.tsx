import { Search } from "lucide-react";
import { useId, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { cn } from "../../lib/cn";
import type { DNSProvider } from "./api";

function matches(p: DNSProvider, q: string): boolean {
  return p.name.toLowerCase().includes(q) || p.code.toLowerCase().includes(q);
}

/**
 * Searchable list of DNS providers (combobox): type to filter by name or code, arrow keys move, Enter picks.
 * <ProviderPicker providers={list} value={code} onChange={setCode} />
 */
export function ProviderPicker({
  providers,
  value,
  onChange,
  autoFocus,
  ...aria
}: {
  providers: DNSProvider[];
  value: string;
  onChange: (code: string) => void;
  autoFocus?: boolean;
  id?: string;
  "aria-labelledby"?: string;
  "aria-describedby"?: string;
  "aria-invalid"?: boolean;
  "aria-required"?: boolean;
}) {
  const listId = useId();
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const listRef = useRef<HTMLUListElement>(null);
  const shown = useMemo(() => {
    const q = query.trim().toLowerCase();
    // Names that start with the query first ("cloud" → Cloudflare before Alibaba Cloud), then by name.
    const rank = (p: DNSProvider) => (q && (p.name.toLowerCase().startsWith(q) || p.code.startsWith(q)) ? 0 : 1);
    return providers.filter((p) => matches(p, q)).sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name));
  }, [providers, query]);
  const current = Math.min(active, shown.length - 1);
  const optionId = (i: number) => `${listId}-${i}`;

  const move = (i: number) => {
    const next = Math.max(0, Math.min(shown.length - 1, i));
    setActive(next);
    document.getElementById(optionId(next))?.scrollIntoView({ block: "nearest" });
  };

  const onKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    const keys: Record<string, () => void> = {
      ArrowDown: () => move(current + 1),
      ArrowUp: () => move(current - 1),
      PageDown: () => move(current + 8),
      PageUp: () => move(current - 8),
      Home: () => move(0),
      End: () => move(shown.length - 1),
      Enter: () => shown[current] && onChange(shown[current].code),
    };
    const fn = keys[e.key];
    if (!fn || ((e.key === "Home" || e.key === "End") && query)) return;
    e.preventDefault();
    fn();
  };

  return (
    <div className="overflow-hidden rounded-lg border border-line bg-surface focus-within:border-accent focus-within:outline-2 focus-within:outline-accent">
      <div className="flex items-center gap-2 border-b border-line px-3">
        <Search className="size-4 shrink-0 text-muted" aria-hidden />
        <input
          id={aria.id}
          role="combobox"
          aria-expanded
          aria-controls={listId}
          aria-autocomplete="list"
          aria-activedescendant={shown.length > 0 ? optionId(current) : undefined}
          aria-labelledby={aria["aria-labelledby"]}
          aria-describedby={aria["aria-describedby"]}
          aria-invalid={aria["aria-invalid"]}
          aria-required={aria["aria-required"]}
          autoFocus={autoFocus}
          value={query}
          onChange={(e) => {
            setQuery(e.target.value);
            setActive(0);
            listRef.current?.scrollTo({ top: 0 });
          }}
          onKeyDown={onKeyDown}
          placeholder={`Search ${providers.length} providers, e.g. Cloudflare`}
          className="h-10 min-w-0 flex-1 bg-transparent text-sm outline-none placeholder:text-muted/70"
          autoComplete="off"
          spellCheck={false}
        />
      </div>
      <ul ref={listRef} id={listId} role="listbox" aria-label="DNS providers" className="max-h-64 overflow-y-auto p-1">
        {shown.map((p, i) => (
          <li
            key={p.code}
            id={optionId(i)}
            role="option"
            aria-selected={p.code === value}
            onMouseDown={(e) => e.preventDefault()}
            onClick={() => onChange(p.code)}
            onMouseMove={() => i !== current && setActive(i)}
            className={cn(
              "flex cursor-default items-baseline justify-between gap-3 rounded-md px-2.5 py-1.5 text-sm",
              i === current && "bg-raised",
              p.code === value && "font-medium text-accent",
            )}
          >
            <span className="truncate">{p.name}</span>
            <span className="shrink-0 font-mono text-[11.5px] text-muted">{p.code}</span>
          </li>
        ))}
        {shown.length === 0 && <li className="px-2.5 py-6 text-center text-sm text-muted">No provider matches “{query.trim()}”.</li>}
      </ul>
    </div>
  );
}
