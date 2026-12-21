import { RefreshCw } from "lucide-react";
import { useCallback, useId, useMemo, type ReactNode } from "react";
import { Controller, useForm, useWatch } from "react-hook-form";
import type { Problem } from "../../api/client";
import { ChangePreviewDialog } from "../../components/ChangePreviewDialog";
import { FormField } from "../../components/FormField";
import { ListInput } from "../../components/ListInput";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogFooter } from "../../components/ui/dialog";
import { Input } from "../../components/ui/input";
import { Select } from "../../components/ui/select";
import { Switch } from "../../components/ui/switch";
import { toast } from "../../components/ui/toast";
import { fieldErrors } from "../../lib/problem";
import { savedButNotLoaded, useDryRunSave } from "../../lib/useDryRunSave";
import { StaleNote, useStaleGuard } from "../../lib/useStaleGuard";
import { CopiesScope, saveOnCopies, useCopies } from "../fleet/copies";
import { mergeChanged } from "../fleet/formModel";
import { useFleetInstances } from "../fleet/lists";
import { useInstance } from "../fleet/instance";
import { RunsOnBody } from "../fleet/listUtil";
import { saveProxyProfile, savedProfileNote, useProxyProfiles, type ProxyProfile, type ProxyProfileInput } from "./api";

export const kindOptions = [
  {
    value: "cloudflare",
    label: "Cloudflare (proxied DNS)",
    description: "Your DNS records are proxied by Cloudflare (orange cloud); visitors reach npme through Cloudflare.",
  },
  {
    value: "cloudflare_tunnel",
    label: "Cloudflare Tunnel",
    description: "cloudflared runs next to npme and forwards visitors through a tunnel.",
  },
  {
    value: "generic",
    label: "Other proxy",
    description: "A load balancer, router or second reverse proxy in front of npme.",
  },
  { value: "custom", label: "Custom", description: "Your own setup: you choose the header and the trusted addresses." },
];

export const kindLabel = (k: string) => kindOptions.find((o) => o.value === k)?.label ?? k;

const headerOptions = [
  { value: "CF-Connecting-IP", label: "CF-Connecting-IP", description: "Set by Cloudflare; holds only the visitor's address." },
  { value: "X-Forwarded-For", label: "X-Forwarded-For", description: "Common standard; a list of addresses, npme skips the trusted proxies." },
  { value: "X-Real-IP", label: "X-Real-IP", description: "One address; a host cannot mix it with profiles that use another header." },
];

const isCloudflare = (k: string) => k === "cloudflare" || k === "cloudflare_tunnel";
const defaultHeader = (k: string) => (isCloudflare(k) ? "CF-Connecting-IP" : "X-Forwarded-For");

type Values = { name: string; kind: string; header: string; cidrs: string[]; enabled: boolean; auto_update: boolean };
type Field = "name" | "kind" | "header" | "cidrs";

const toValues = (p?: ProxyProfile): Values => ({
  name: p?.name ?? "",
  kind: p?.kind ?? "generic",
  header: p?.header ?? "X-Forwarded-For",
  cidrs: p?.cidrs ?? [],
  enabled: p?.enabled ?? true,
  auto_update: p?.auto_update ?? false,
});

/** The request body of the form values. */
const bodyOf = (v: Values): ProxyProfileInput => ({
  name: v.name.trim(),
  kind: v.kind,
  header: v.header,
  cidrs: v.cidrs,
  enabled: v.enabled,
  auto_update: v.kind === "cloudflare" && v.auto_update,
});

/** The body that would store a profile unchanged. */
const inputOf = (p?: ProxyProfile) => bodyOf(toValues(p));

/** Field errors of a problem placed at the inputs; "cidrs.3" becomes an error at the list naming the value. */
function placeErrors(p: Problem, v: Values): { fields: Partial<Record<Field, string>>; alert: Problem | null } {
  if (p.code === "name_taken") return { fields: { name: [p.detail, p.hint].filter(Boolean).join(" ") }, alert: null };
  const fields: Partial<Record<Field, string>> = {};
  let other = false;
  for (const [k, msg] of Object.entries(fieldErrors(p))) {
    const m = /^cidrs(?:\.(\d+))?$/.exec(k);
    if (m) fields.cidrs ??= m[1] !== undefined && v.cidrs[Number(m[1])] ? `${v.cidrs[Number(m[1])]}: ${msg}` : msg;
    else if (k === "name" || k === "kind" || k === "header") fields[k] ??= msg;
    else other = true;
  }
  if (Object.keys(fields).length > 0 && !other) {
    return { fields, alert: { status: p.status, code: p.code, detail: "Fix the fields marked in red, then preview again." } };
  }
  // proxy_profiles_conflict and every other problem: detail + hint in the alert.
  return { fields, alert: p };
}

/** On/off row with label and help, like the host form's switches. */
function SwitchRow({ label, help, checked, onChange }: { label: string; help: ReactNode; checked: boolean; onChange: (v: boolean) => void }) {
  const id = useId();
  return (
    <div className="flex items-start justify-between gap-4">
      <div className="min-w-0">
        <label htmlFor={id} className="text-sm font-medium">
          {label}
        </label>
        <p id={`${id}-help`} className="mt-0.5 text-[13px] text-muted">
          {help}
        </p>
      </div>
      <Switch id={id} checked={checked} onCheckedChange={onChange} aria-describedby={`${id}-help`} className="mt-0.5" />
    </div>
  );
}

function ProfileForm({ profile, onDone }: { profile?: ProxyProfile; onDone: (saved?: ProxyProfile) => void }) {
  const id = profile?.id;
  const inst = useInstance();
  const all = useProxyProfiles();
  const form = useForm<Values>({ defaultValues: toValues(profile) });
  const [kind, autoUpdate] = useWatch({ control: form.control, name: ["kind", "auto_update"] });
  const copies = useCopies();
  const fleet = useFleetInstances();
  const send = useCallback(
    async (body: ProxyProfileInput, dryRun: boolean) => {
      const r = await saveProxyProfile(body, id, dryRun, inst);
      // The other identical copies of a grouped row get the same change.
      // Only the changed fields: auto update is not part of the grouping and may differ per copy.
      if (!dryRun && id) {
        await saveOnCopies(copies, (c) => saveProxyProfile(mergeChanged(inputOf(profile), body, inputOf(c.row as ProxyProfile)), c.id, false, c.ref), fleet.nameOf(inst));
      }
      return r;
    },
    [id, inst, copies, fleet, profile],
  );
  const save = useDryRunSave(send);
  const guard = useStaleGuard(form, profile?.updated_at, () => toValues(profile), save.pending);
  const placed = useMemo(() => (save.problem ? placeErrors(save.problem, form.getValues()) : null), [save.problem, form]);
  const err = (f: Field) => form.formState.errors[f]?.message ?? placed?.fields[f];

  // A new kind brings its default header and auto update; switching an existing profile back to its stored kind
  // restores the stored values.
  const changeKind = (k: string) => {
    const stored = profile?.kind === k;
    form.setValue("kind", k, { shouldDirty: true });
    form.setValue("header", stored ? profile.header : defaultHeader(k), { shouldDirty: true });
    form.setValue("auto_update", stored ? profile.auto_update === true : k === "cloudflare", { shouldDirty: true });
    // A new Cloudflare profile starts with the ranges another Cloudflare profile already keeps up to date.
    if (k === "cloudflare" && form.getValues("cidrs").length === 0) {
      const source = all.data?.find((p) => p.kind === "cloudflare" && p.auto_update && (p.cidrs?.length ?? 0) > 0);
      if (source) form.setValue("cidrs", [...(source.cidrs ?? [])], { shouldDirty: true });
    }
  };

  const onSubmit = (v: Values) => save.preview(bodyOf(v));

  return (
    <form
      noValidate
      onSubmit={(e) => {
        // React passes events up through portals: from a dialog inside the host form the submit must stop here.
        e.stopPropagation();
        return form.handleSubmit(onSubmit)(e);
      }}
      className="space-y-5"
    >
      <CopiesScope />
      {guard.stale && <StaleNote what="profile" onReload={guard.reload} />}
      <FormField label="Name" required help="Shown on hosts when you choose which profiles apply." error={err("name")}>
        <Input autoFocus placeholder="Office router" {...form.register("name", { validate: (v) => v.trim() !== "" || "Enter a name." })} />
      </FormField>
      <FormField label="What sits in front of npme?" help={kindOptions.find((o) => o.value === kind)?.description} error={err("kind")}>
        <Select value={kind} onValueChange={changeKind} options={kindOptions.map(({ value, label }) => ({ value, label }))} />
      </FormField>
      <Controller
        control={form.control}
        name="header"
        render={({ field }) => (
          <FormField
            label="Header with the visitor's address"
            help="The proxy writes the visitor's address into this request header. npme reads it only from the trusted addresses below."
            error={err("header")}
          >
            <Select value={field.value} onValueChange={field.onChange} options={headerOptions} />
          </FormField>
        )}
      />
      {kind === "cloudflare" && (
        <Controller
          control={form.control}
          name="auto_update"
          render={({ field }) => (
            <SwitchRow
              label="Update automatically"
              help="Refresh Cloudflare's IP ranges daily. npme then replaces the list below with the ranges Cloudflare publishes."
              checked={field.value}
              onChange={field.onChange}
            />
          )}
        />
      )}
      <Controller
        control={form.control}
        name="cidrs"
        rules={{ validate: (v, all) => !all.enabled || v.length > 0 || "An enabled profile needs at least one address range." }}
        render={({ field }) => (
          <FormField
            label="Trusted proxy addresses"
            error={err("cidrs")}
            help={
              kind === "cloudflare" && autoUpdate ? (
                <span className="inline-flex items-start gap-1.5">
                  <RefreshCw className="mt-0.5 size-3.5 shrink-0" aria-hidden />
                  Kept up to date by npme every day; changes you make here are replaced at the next refresh.
                </span>
              ) : (
                "Address ranges of the proxy. npme believes the header only on requests from these addresses, so nobody else can fake a visitor's address."
              )
            }
          >
            <ListInput value={field.value} onChange={field.onChange} placeholder={isCloudflare(kind) ? "173.245.48.0/20" : "192.0.2.10/32"} />
          </FormField>
        )}
      />
      <Controller
        control={form.control}
        name="enabled"
        render={({ field }) => (
          <SwitchRow
            label="Enabled"
            help="Off: no host trusts this proxy. Hosts that use it then see the proxy's address instead of the visitor's."
            checked={field.value}
            onChange={field.onChange}
          />
        )}
      />
      <ProblemAlert problem={placed?.alert ?? null} fields={[]} />
      <DialogFooter>
        <DialogClose asChild>
          <Button variant="secondary">Cancel</Button>
        </DialogClose>
        <Button type="submit" pending={save.pending && save.diff === null}>
          Preview changes
        </Button>
      </DialogFooter>
      <ChangePreviewDialog
        open={save.diff !== null}
        diff={save.diff ?? ""}
        pending={save.pending}
        title={id ? `Save profile "${profile?.name}"` : "Create proxy profile"}
        confirmLabel={id ? "Save profile" : "Create profile"}
        onOpenChange={(o) => !o && save.reset()}
        onConfirm={() =>
          save.confirm().then(
            (r) => {
              toast({
                title: id ? "Proxy profile saved" : "Proxy profile created",
                description: savedProfileNote(r.proxy_profile.name, r.proxy_profile.enabled === true),
              });
              onDone(r.proxy_profile);
            },
            (e) => {
              if (savedButNotLoaded(e, "proxy profile")) onDone();
            },
          )
        }
      />
    </form>
  );
}

/** Create (profile undefined) or edit a proxy profile. Save = preview the nginx diff, then confirm. */
export function ProxyProfileDialog({
  open,
  onOpenChange,
  profile,
  onCreated,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  profile?: ProxyProfile;
  /** Inline create (host form): the profile is created on the surrounding instance (no "Runs on") and handed over. */
  onCreated?: (p: ProxyProfile) => void;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        title={profile ? `Edit "${profile.name}"` : "New proxy profile"}
        description="Tells npme which proxy to trust for the visitor's real address."
      >
        {/* Remount per opened object; a background refetch of the same object does not reset the form. */}
        {open && (
          <RunsOnBody create={!profile && !onCreated}>
            <ProfileForm
              key={profile?.id ?? "new"}
              profile={profile}
              onDone={(p) => {
                if (p && !profile) onCreated?.(p);
                onOpenChange(false);
              }}
            />
          </RunsOnBody>
        )}
      </DialogContent>
    </Dialog>
  );
}
