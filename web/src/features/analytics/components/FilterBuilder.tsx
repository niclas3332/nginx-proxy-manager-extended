import { Plus, X } from "lucide-react";
import { Popover as P } from "radix-ui";
import { useId, useState, type ReactNode } from "react";
import { Button } from "../../../components/ui/button";
import { Checkbox } from "../../../components/ui/checkbox";
import { Input } from "../../../components/ui/input";
import { Select } from "../../../components/ui/select";
import { cn } from "../../../lib/cn";
import {
  fieldNames,
  fixedValues,
  MAX_COND_VALUES,
  MAX_CONDS,
  normalizeValue,
  opNames,
  opsFor,
  rawOnlyCond,
  validCond,
  valueError,
  type Cond,
  type CondField,
  type CondOp,
} from "../conds";
import { condValueLabel } from "../labels";
import { replaceCond, withCond, withoutCond, type AnalyticsState, type Bots } from "../state";
import { ValueSuggest } from "./ValueSuggest";

/** Fields the builder offers, in menu order; "bots" is the Bot field (the bots setting, not a condition). */
type BuilderField = CondField | "bots";
const fieldOrder: BuilderField[] = ["domain", "path", "status", "status_class", "method", "country", "ip", "asn", "browser", "os", "device", "referrer_domain", "user_agent", "blocked", "rule", "bots"];

const botChoices: { value: Bots; label: string }[] = [
  { value: "include", label: "All requests" },
  { value: "exclude", label: "Without bots" },
  { value: "only", label: "Bots only" },
];

const placeholders: Partial<Record<CondField, string>> = {
  domain: "example.com",
  path: "/api",
  ip: "203.0.113.9 or 203.0.113.0/24",
  country: "DE",
  status: "404",
  method: "POST",
  browser: "Chrome",
  os: "Windows",
  referrer_domain: "www.example.org",
  asn: "64500",
  user_agent: "curl",
};

/** Paths and user agents keep leading and trailing spaces (they are part of the value); other fields are trimmed. */
const keepSpaces = (f: CondField) => f === "path" || f === "user_agent";

/** A popover anchored at trigger (radix Popover); content is mounted only while open. */
export function FilterPopover({ open, onOpenChange, trigger, children }: { open: boolean; onOpenChange: (o: boolean) => void; trigger: ReactNode; children: ReactNode }) {
  return (
    <P.Root open={open} onOpenChange={onOpenChange}>
      <P.Trigger asChild>{trigger}</P.Trigger>
      <P.Portal>
        <P.Content
          align="start"
          sideOffset={6}
          collisionPadding={12}
          className="z-50 w-[min(26rem,calc(100vw-1.5rem))] rounded-lg border border-line bg-surface p-3 shadow-lg animate-fade-in"
        >
          {open && children}
        </P.Content>
      </P.Portal>
    </P.Root>
  );
}

/**
 * Editor of one filter: field, condition and values (several values are alternatives; free text is always allowed,
 * suggestions come from the stored requests). index: the condition being edited (null = a new one); bots: the Bot
 * field (the bots setting). onDone gets the new state.
 */
export function CondEditor({
  state,
  now,
  index,
  bots = false,
  rawNote,
  onDone,
  onCancel,
}: {
  state: AnalyticsState;
  now: number;
  index: number | null;
  bots?: boolean;
  /** Shown under a raw-only condition (e.g. how long single requests are kept). */
  rawNote?: string;
  onDone: (next: AnalyticsState) => void;
  onCancel: () => void;
}) {
  const ids = useId();
  const editing = index !== null ? state.conds[index] : undefined;
  const [field, setField] = useState<BuilderField>(bots ? "bots" : (editing?.field ?? "path"));
  const [op, setOp] = useState<CondOp>(editing?.op ?? "is");
  const [values, setValues] = useState<string[]>(editing && editing.op !== "between" ? editing.values : []);
  const [low, setLow] = useState(editing?.op === "between" ? editing.values[0] : "");
  const [high, setHigh] = useState(editing?.op === "between" ? editing.values[1] : "");
  const [input, setInput] = useState("");
  const [botsValue, setBotsValue] = useState<Bots>(state.bots === "include" ? "exclude" : state.bots);
  const [error, setError] = useState<string | null>(null);

  // The fields to offer: a stored "bot" condition can be edited, but new ones use the Bot field.
  const fields = editing?.field === "bot" ? [...fieldOrder, "bot" as const] : fieldOrder;
  const fieldOptions = fields.map((f) => ({ value: f, label: f === "bots" ? "Bot" : fieldNames[f] }));
  const condField = field === "bots" ? null : field;
  const ops = condField ? opsFor(condField) : [];
  const fixed = condField ? fixedValues[condField] : undefined;
  // Suggestions use every other filter of the page.
  const base = index !== null ? withoutCond(state, index) : state;

  const changeField = (f: BuilderField) => {
    setField(f);
    setError(null);
    setInput("");
    if (f === "bots") return;
    const nextOps = opsFor(f);
    if (!nextOps.includes(op)) setOp(nextOps[0]);
    setValues((vs) => vs.map((v) => normalizeValue(f, v)).filter((v) => valueError(f, v) === null));
  };

  const add = (raw: string): boolean => {
    if (!condField) return false;
    const v = normalizeValue(condField, keepSpaces(condField) ? raw : raw.trim());
    const err = valueError(condField, v);
    if (err) {
      setError(err);
      return false;
    }
    if (!values.includes(v)) {
      if (values.length >= MAX_COND_VALUES) {
        setError(`At most ${MAX_COND_VALUES} values.`);
        return false;
      }
      setValues([...values, v]);
    }
    setError(null);
    setInput("");
    return true;
  };
  const toggle = (v: string) => setValues((vs) => (vs.includes(v) ? vs.filter((x) => x !== v) : vs.length < MAX_COND_VALUES ? [...vs, v] : vs));

  const build = (): Cond | null => {
    if (!condField) return null;
    if (op === "between") {
      const lo = normalizeValue(condField, low);
      const hi = normalizeValue(condField, high);
      const c: Cond = { field: condField, op, values: [lo, hi] };
      if (!validCond(c)) {
        setError(valueError(condField, lo) ?? valueError(condField, hi) ?? "The first number must not be above the second.");
        return null;
      }
      return c;
    }
    let vs = values;
    if (input.trim() !== "") {
      const v = normalizeValue(condField, keepSpaces(condField) ? input : input.trim());
      const err = valueError(condField, v);
      if (err) {
        setError(err);
        return null;
      }
      if (!vs.includes(v)) vs = [...vs, v];
    }
    if (vs.length === 0) {
      setError("Add at least one value.");
      return null;
    }
    const c: Cond = { field: condField, op, values: vs.slice(0, MAX_COND_VALUES) };
    return validCond(c) ? c : null;
  };

  const apply = () => {
    if (field === "bots") {
      onDone({ ...state, bots: botsValue });
      return;
    }
    const c = build();
    if (!c) return;
    onDone(index !== null ? replaceCond(state, index, c) : withCond(state, c));
  };

  const raw = condField !== null && rawOnlyCond({ field: condField, op, values: [] });

  return (
    <form
      className="space-y-3"
      onSubmit={(e) => {
        e.preventDefault();
        apply();
      }}
    >
      <div className="grid grid-cols-2 gap-2">
        <div className="space-y-1">
          <span id={`${ids}-field`} className="text-xs text-muted">
            Field
          </span>
          <Select aria-labelledby={`${ids}-field`} value={field} onValueChange={(v) => changeField(v as BuilderField)} options={fieldOptions} className="h-8" />
        </div>
        <div className="space-y-1">
          <span id={`${ids}-op`} className="text-xs text-muted">
            Condition
          </span>
          {field === "bots" ? (
            <Select aria-labelledby={`${ids}-op`} value={botsValue} onValueChange={(v) => setBotsValue(v as Bots)} options={botChoices} className="h-8" />
          ) : (
            <Select
              aria-labelledby={`${ids}-op`}
              value={op}
              onValueChange={(v) => {
                setOp(v as CondOp);
                setError(null);
              }}
              options={ops.map((o) => ({ value: o, label: opNames[o] }))}
              className="h-8"
            />
          )}
        </div>
      </div>

      {condField && op === "between" && (
        <div className="flex items-center gap-2">
          <Input aria-label="From" inputMode="numeric" className="h-8" placeholder={condField === "status" ? "400" : "1"} value={low} onChange={(e) => setLow(e.target.value)} />
          <span className="text-[13px] text-muted">and</span>
          <Input aria-label="To" inputMode="numeric" className="h-8" placeholder={condField === "status" ? "499" : "64500"} value={high} onChange={(e) => setHigh(e.target.value)} />
        </div>
      )}

      {condField && op !== "between" && fixed && (
        <div className="grid grid-cols-2 gap-1.5" role="group" aria-label="Values">
          {fixed.map((v) => (
            <label key={v} className="flex items-center gap-2 text-[13px]">
              <Checkbox checked={values.includes(v)} onCheckedChange={() => toggle(v)} />
              {condValueLabel(condField, v)}
            </label>
          ))}
        </div>
      )}

      {condField && op !== "between" && !fixed && (
        <div className="space-y-2">
          {values.length > 0 && (
            <ul className="flex flex-wrap gap-1.5" aria-label="Chosen values">
              {values.map((v) => (
                <li key={v} className="inline-flex max-w-full items-center gap-1 rounded-full bg-raised py-0.5 pr-1 pl-2 text-xs">
                  <span className="min-w-0 truncate font-mono" title={v}>
                    {condValueLabel(condField, v)}
                  </span>
                  <button type="button" className="grid size-4 place-items-center rounded-full text-muted hover:text-ink" aria-label={`Remove value ${v}`} onClick={() => toggle(v)}>
                    <X className="size-3" aria-hidden />
                  </button>
                </li>
              ))}
            </ul>
          )}
          <div className="flex gap-2">
            <Input
              aria-label={`${fieldNames[condField]} value`}
              className="h-8"
              mono
              placeholder={placeholders[condField] ?? ""}
              maxLength={condField === "path" || condField === "referrer_domain" || condField === "user_agent" ? 2048 : 512}
              value={input}
              autoFocus
              onChange={(e) => {
                setInput(e.target.value);
                setError(null);
              }}
              onKeyDown={(e) => {
                // Enter adds the typed value; Enter on an empty field applies the filter (form submit).
                if (e.key === "Enter" && input.trim() !== "") {
                  e.preventDefault();
                  add(input);
                }
              }}
            />
            <Button type="button" variant="secondary" size="sm" disabled={input.trim() === ""} onClick={() => add(input)}>
              Add
            </Button>
          </div>
          <ValueSuggest base={base} now={now} field={condField} q={input} selected={values} onPick={toggle} />
        </div>
      )}

      {error && (
        <p role="alert" className="text-xs text-danger">
          {error}
        </p>
      )}
      {raw && (
        <p className="text-xs text-muted">
          {fieldNames[condField!]} {op === "is" ? "filters" : "conditions"} read single stored requests{rawNote ? `, ${rawNote}` : ""}.
        </p>
      )}
      {condField && op !== "between" && !fixed && <p className="text-xs text-muted">Several values: any of them matches{op === "not" ? " (is not: none of them)" : ""}.</p>}

      <div className="flex justify-end gap-2">
        <Button type="button" variant="ghost" size="sm" onClick={onCancel}>
          Cancel
        </Button>
        <Button type="submit" size="sm">
          {index !== null || bots ? "Apply" : "Add filter"}
        </Button>
      </div>
    </form>
  );
}

/**
 * "+ Filter": opens the editor for a new filter.
 * <FilterBuilder state={s} now={now} onChange={set} />
 */
export function FilterBuilder({ state, now, onChange, rawNote, className }: { state: AnalyticsState; now: number; onChange: (next: AnalyticsState) => void; rawNote?: string; className?: string }) {
  const [open, setOpen] = useState(false);
  const full = state.conds.length >= MAX_CONDS;
  return (
    <FilterPopover
      open={open}
      onOpenChange={setOpen}
      trigger={
        <Button variant="secondary" size="sm" className={cn("h-7 rounded-full", className)} disabled={full} title={full ? `At most ${MAX_CONDS} filters` : undefined}>
          <Plus aria-hidden />
          Filter
        </Button>
      }
    >
      <CondEditor
        state={state}
        now={now}
        index={null}
        rawNote={rawNote}
        onCancel={() => setOpen(false)}
        onDone={(next) => {
          setOpen(false);
          onChange(next);
        }}
      />
    </FilterPopover>
  );
}
