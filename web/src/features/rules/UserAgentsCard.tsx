import { Plus, X } from "lucide-react";
import { useId, useState } from "react";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
import { Input } from "../../components/ui/input";
import { Switch } from "../../components/ui/switch";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { cn } from "../../lib/cn";
import { FieldNote, mixedSwitch, type FieldBinding } from "../fleet/FleetForm";
import { maxCustomUA, normalizeUA, uaPatternError } from "./model";

export type UAEntry = { pattern: string; ban: boolean };

/** The form fields of the blocked user agents (part of the Rules form values). */
export type UAValues = { ua_off: string[]; ua_ban: string[]; ua_custom: UAEntry[] };

const toggle = (list: string[], v: string, on: boolean) => (on ? [...new Set([...list, v])] : list.filter((x) => x !== v));

/** The list an edit starts from: the edit, the list every instance has, or (values differ) the items every instance has. */
function startList<T>(f: FieldBinding<T[]>, same: (a: T, b: T) => boolean): T[] {
  if (f.value !== undefined) return f.value;
  const [first, ...rest] = f.values.map((v) => v.value);
  return (first ?? []).filter((x) => rest.every((l) => l.some((y) => same(x, y))));
}

/** Whether item is in the list on every instance (true), on none (false) or on some (undefined). */
function inLists(f: FieldBinding<string[]>, item: string): boolean | undefined {
  if (f.value !== undefined) return f.value.includes(item);
  const has = f.values.map((v) => v.value.includes(item));
  return has.every(Boolean) ? true : has.some(Boolean) ? undefined : false;
}

const eq = (a: string, b: string) => a === b;
const entryEq = (a: UAEntry, b: UAEntry) => a.pattern === b.pattern && a.ban === b.ban;
const listText = (l: string[]) => (l.length === 0 ? "none" : l.join(", "));
const entriesText = (l: UAEntry[]) => (l.length === 0 ? "none" : l.map((e) => (e.ban ? `${e.pattern} (ban at once)` : e.pattern)).join(", "));

/** Built-in patterns: each with its switch (off = builtin_off) and "Ban at once" (builtin_ban); striped where the instances differ. */
function Builtins({ off, ban, builtins, disabled }: { off: FieldBinding<string[]>; ban: FieldBinding<string[]>; builtins: string[]; disabled: boolean }) {
  return (
    <div className="space-y-1.5">
      <Table>
        <THead>
          <tr>
            <TH>Built-in</TH>
            <TH className="w-28">Ban at once</TH>
            <TH className="w-16 text-right">On</TH>
          </tr>
        </THead>
        <TBody>
          {builtins.map((p) => {
            const isOff = inLists(off, p);
            const isBan = inLists(ban, p);
            return (
              <TR key={p}>
                <TD className="font-mono text-[13px]">{p}</TD>
                <TD>
                  <Checkbox
                    aria-label={`Ban ${p} at once`}
                    checked={isBan === undefined ? "indeterminate" : isBan}
                    disabled={disabled || isOff === true}
                    onCheckedChange={(c) => ban.set(toggle(startList(ban, eq), p, c === true))}
                  />
                </TD>
                <TD className="text-right">
                  <Switch
                    aria-label={`Block ${p}`}
                    checked={isOff === false}
                    disabled={disabled}
                    className={cn(isOff === undefined && mixedSwitch)}
                    title={isOff === undefined ? "Mixed: click to turn it on for all" : undefined}
                    onCheckedChange={(c) => off.set(toggle(startList(off, eq), p, isOff === undefined ? false : !c))}
                  />
                </TD>
              </TR>
            );
          })}
        </TBody>
      </Table>
      <FieldNote field={off} format={(l) => `turned off: ${listText(l)}`} />
      <FieldNote field={ban} format={(l) => `ban at once: ${listText(l)}`} />
    </div>
  );
}

/** Own patterns: add (checked like the server does), "Ban at once" and remove. */
function Custom({ custom, builtins, disabled }: { custom: FieldBinding<UAEntry[]>; builtins: string[]; disabled: boolean }) {
  const [text, setText] = useState("");
  const [error, setError] = useState<string | null>(null);
  const inputId = useId();
  const list = startList(custom, entryEq);
  const add = () => {
    const p = normalizeUA(text);
    const msg = uaPatternError(p);
    if (msg) return setError(msg);
    if (list.some((e) => e.pattern === p) || builtins.includes(p)) return setError("This pattern is already in the list.");
    if (list.length >= maxCustomUA) return setError(`At most ${maxCustomUA} own entries.`);
    custom.set([...list, { pattern: p, ban: false }]);
    setText("");
    setError(null);
  };
  return (
    <div className="space-y-3">
      {list.length > 0 && (
        <Table>
          <THead>
            <tr>
              <TH>{custom.mixed ? "Own entry on every instance" : "Own entry"}</TH>
              <TH className="w-28">Ban at once</TH>
              <TH className="w-16">
                <span className="sr-only">Remove</span>
              </TH>
            </tr>
          </THead>
          <TBody>
            {list.map((e, i) => (
              <TR key={e.pattern}>
                <TD className="font-mono text-[13px]">{e.pattern}</TD>
                <TD>
                  <Checkbox
                    aria-label={`Ban ${e.pattern} at once`}
                    checked={e.ban}
                    disabled={disabled}
                    onCheckedChange={(c) => custom.set(list.map((x, j) => (j === i ? { ...x, ban: c === true } : x)))}
                  />
                </TD>
                <TD className="text-right">
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon"
                    className="size-8"
                    aria-label={`Remove ${e.pattern}`}
                    disabled={disabled}
                    onClick={() => custom.set(list.filter((_, j) => j !== i))}
                  >
                    <X aria-hidden />
                  </Button>
                </TD>
              </TR>
            ))}
          </TBody>
        </Table>
      )}
      <FieldNote field={custom} format={entriesText} />
      {!disabled && (
        <div>
          <label htmlFor={inputId} className="text-sm font-medium">
            Add an own entry
          </label>
          <div className="mt-1.5 flex gap-2">
            <Input
              id={inputId}
              mono
              maxLength={64}
              placeholder="badbot"
              value={text}
              aria-invalid={error ? true : undefined}
              onChange={(e) => {
                setText(e.target.value);
                setError(null);
              }}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  add();
                }
              }}
              className="sm:max-w-72"
            />
            <Button type="button" variant="secondary" onClick={add} disabled={text.trim() === ""}>
              <Plus aria-hidden />
              Add
            </Button>
          </div>
          {error && <p className="mt-1 text-[13px] text-danger">{error}</p>}
        </div>
      )}
      <p className="text-[13px] text-muted">
        Text the User-Agent header contains, not case-sensitive. 100 custom entries. {list.length > 0 && `${list.length} used.`}
      </p>
    </div>
  );
}

/**
 * Settings of the rule "Blocked user agents": the built-in list and the own entries. Where the instances differ, an
 * edit starts from what every instance has and sets the list on all of them (the note shows each instance's list).
 */
export function UserAgentsSettings({
  off,
  ban,
  custom,
  builtins,
  disabled,
}: {
  off: FieldBinding<string[]>;
  ban: FieldBinding<string[]>;
  custom: FieldBinding<UAEntry[]>;
  builtins: string[];
  disabled: boolean;
}) {
  return (
    <div className="space-y-5">
      <Builtins off={off} ban={ban} builtins={builtins} disabled={disabled} />
      <Custom custom={custom} builtins={builtins} disabled={disabled} />
      <p className="text-[13px] text-muted">
        “Ban at once” blocks the address on its first refused request instead of counting it as one hit. ACME challenges, deploys, git webhooks and the
        admin host are never refused.
      </p>
    </div>
  );
}
