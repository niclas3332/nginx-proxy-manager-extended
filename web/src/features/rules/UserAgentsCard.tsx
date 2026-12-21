import { Plus, X } from "lucide-react";
import { useId, useState } from "react";
import { Controller, type Control } from "react-hook-form";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
import { Input } from "../../components/ui/input";
import { Switch } from "../../components/ui/switch";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { maxCustomUA, normalizeUA, uaPatternError } from "./model";

export type UAEntry = { pattern: string; ban: boolean };

/** The form fields of the blocked user agents (part of the Rules form values). */
export type UAValues = { ua_off: string[]; ua_ban: string[]; ua_custom: UAEntry[] };

const toggle = (list: string[], v: string, on: boolean) => (on ? [...new Set([...list, v])] : list.filter((x) => x !== v));

/** Built-in patterns: each with its switch (off = builtin_off) and "Ban at once" (builtin_ban). */
function Builtins({ control, builtins, disabled }: { control: Control<UAValues>; builtins: string[]; disabled: boolean }) {
  return (
    <Controller
      control={control}
      name="ua_off"
      render={({ field: off }) => (
        <Controller
          control={control}
          name="ua_ban"
          render={({ field: ban }) => (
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
                  const on = !off.value.includes(p);
                  return (
                    <TR key={p}>
                      <TD className="font-mono text-[13px]">{p}</TD>
                      <TD>
                        <Checkbox
                          aria-label={`Ban ${p} at once`}
                          checked={ban.value.includes(p)}
                          disabled={disabled || !on}
                          onCheckedChange={(c) => ban.onChange(toggle(ban.value, p, c === true))}
                        />
                      </TD>
                      <TD className="text-right">
                        <Switch aria-label={`Block ${p}`} checked={on} disabled={disabled} onCheckedChange={(c) => off.onChange(toggle(off.value, p, !c))} />
                      </TD>
                    </TR>
                  );
                })}
              </TBody>
            </Table>
          )}
        />
      )}
    />
  );
}

/** Own patterns: add (checked like the server does), "Ban at once" and remove. */
function Custom({ control, builtins, disabled }: { control: Control<UAValues>; builtins: string[]; disabled: boolean }) {
  const [text, setText] = useState("");
  const [error, setError] = useState<string | null>(null);
  const inputId = useId();
  return (
    <Controller
      control={control}
      name="ua_custom"
      render={({ field }) => {
        const list = field.value;
        const add = () => {
          const p = normalizeUA(text);
          const msg = uaPatternError(p);
          if (msg) return setError(msg);
          if (list.some((e) => e.pattern === p) || builtins.includes(p)) return setError("This pattern is already in the list.");
          if (list.length >= maxCustomUA) return setError(`At most ${maxCustomUA} own entries.`);
          field.onChange([...list, { pattern: p, ban: false }]);
          setText("");
          setError(null);
        };
        return (
          <div className="space-y-3">
            {list.length > 0 && (
              <Table>
                <THead>
                  <tr>
                    <TH>Own entry</TH>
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
                          onCheckedChange={(c) => field.onChange(list.map((x, j) => (j === i ? { ...x, ban: c === true } : x)))}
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
                          onClick={() => field.onChange(list.filter((_, j) => j !== i))}
                        >
                          <X aria-hidden />
                        </Button>
                      </TD>
                    </TR>
                  ))}
                </TBody>
              </Table>
            )}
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
      }}
    />
  );
}

/** Settings of the rule "Blocked user agents": the built-in list and the own entries. */
export function UserAgentsSettings({ control, builtins, disabled }: { control: Control<UAValues>; builtins: string[]; disabled: boolean }) {
  return (
    <div className="space-y-5">
      <Builtins control={control} builtins={builtins} disabled={disabled} />
      <Custom control={control} builtins={builtins} disabled={disabled} />
      <p className="text-[13px] text-muted">
        “Ban at once” blocks the address on its first refused request instead of counting it as one hit. ACME challenges, deploys, git webhooks and the
        admin host are never refused.
      </p>
    </div>
  );
}
