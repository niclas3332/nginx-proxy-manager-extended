import { Plus } from "lucide-react";
import { useState } from "react";
import { FormField } from "../../components/FormField";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { Select, type SelectOption } from "../../components/ui/select";
import { useCan } from "../auth/useMe";
import { useSites } from "../sites/api";
import { NewSiteDialog } from "../sites/NewSiteDialog";
import { CLOUDFLARE_NOTE, statusError, type ResponseValues } from "./responses";

/**
 * One answer to blocked addresses (limited false) or limited requests: close, a status with npme's page or an empty
 * body, or a static site of the current instance with a status (with "New site" inline). inheritLabel adds the
 * inherit choice (a host's own answer) with the instance's answer as its text.
 */
export function ResponseEditor({
  value,
  onChange,
  limited,
  inheritLabel,
  disabled,
  siteError,
}: {
  value: ResponseValues;
  onChange: (v: ResponseValues) => void;
  limited: boolean;
  inheritLabel?: string;
  disabled?: boolean;
  /** An API error of the site field. */
  siteError?: string;
}) {
  const can = useCan();
  const sites = useSites(value.kind === "site");
  const [adding, setAdding] = useState(false);
  const set = (p: Partial<ResponseValues>) => onChange({ ...value, ...p });
  const kinds: SelectOption[] = [
    ...(inheritLabel !== undefined ? [{ value: "inherit", label: "Same as the instance", description: inheritLabel }] : []),
    { value: "close", label: "Close the connection", description: limited ? "nginx answers 444: no answer at all." : "No answer at all (444). Scanners learn nothing." },
    { value: "status", label: "Status with a page", description: "npme's small page or an empty body." },
    { value: "site", label: "Static site", description: "One of your sites with the status you choose." },
  ];
  const siteOptions: SelectOption[] = (sites.data ?? [])
    .slice()
    .sort((a, b) => a.name.localeCompare(b.name))
    .map((s) => ({ value: s.id, label: s.name, description: s.active_version ? `Version #${s.active_version.number} live` : "Nothing live yet: the fallback page answers" }));
  if (value.site_id && sites.data && !siteOptions.some((o) => o.value === value.site_id)) siteOptions.push({ value: value.site_id, label: "Site not visible to you", description: value.site_id });
  const statusErr = statusError(value, limited);
  const canCreate = can("sites:write", "site", "*");
  return (
    <div className="space-y-3">
      <FormField label="Answer">
        <Select value={value.kind} onValueChange={(k) => set({ kind: k as ResponseValues["kind"] })} options={kinds} disabled={disabled} className="sm:max-w-80" />
      </FormField>
      {(value.kind === "status" || value.kind === "site") && (
        <div className="grid gap-4 sm:grid-cols-2">
          {limited ? (
            <FormField label="Status" help="429 sends Retry-After. A connection limit always answers 503." error={statusErr}>
              <Select
                value={value.status}
                onValueChange={(s) => set({ status: s })}
                options={[
                  { value: "429", label: "429 Too Many Requests" },
                  { value: "503", label: "503 Service Unavailable" },
                ]}
                disabled={disabled}
                className="sm:max-w-60"
              />
            </FormField>
          ) : (
            <FormField label="Status" help="400 to 599, for example 403 or 451." error={statusErr}>
              <Input type="number" inputMode="numeric" min={400} max={599} value={value.status} onChange={(e) => set({ status: e.target.value })} disabled={disabled} className="sm:max-w-40" />
            </FormField>
          )}
          {value.kind === "status" && (
            <FormField label="Body">
              <Select
                value={value.body}
                onValueChange={(b) => set({ body: b as ResponseValues["body"] })}
                options={[
                  { value: "page", label: "npme's page", description: limited ? "“Too many requests. Please wait a moment and try again.”" : "“Access denied. Requests from your address are blocked.”" },
                  { value: "empty", label: "Empty" },
                ]}
                disabled={disabled}
                className="sm:max-w-60"
              />
            </FormField>
          )}
          {value.kind === "site" && (
            <FormField label="Site" required error={siteError} help="Every path answers the site's file of that path, else its index.html.">
              <Select
                value={value.site_id || undefined}
                onValueChange={(s) => set({ site_id: s })}
                options={siteOptions}
                placeholder={sites.isPending ? "Loading sites…" : siteOptions.length === 0 ? "No sites yet" : "Choose a site"}
                disabled={disabled || sites.isError}
                className="sm:max-w-72"
              />
            </FormField>
          )}
          {value.kind === "site" && canCreate && !disabled && (
            <div className="-mt-2 sm:col-start-2">
              <Button type="button" variant="ghost" size="sm" onClick={() => setAdding(true)}>
                <Plus aria-hidden />
                New site
              </Button>
            </div>
          )}
        </div>
      )}
      {value.kind === "inherit" && inheritLabel && <p className="text-[13px] text-muted">{inheritLabel}</p>}
      {value.kind === "close" && <p className="text-[13px] text-muted">{CLOUDFLARE_NOTE}</p>}
      <NewSiteDialog open={adding} onOpenChange={setAdding} onCreated={(s) => set({ site_id: s.id })} />
    </div>
  );
}
