import { ChevronRight, Eye, EyeOff, ExternalLink } from "lucide-react";
import { useId, useMemo, useState, type ComponentProps } from "react";
import { Controller, useForm, useWatch, type UseFormReturn } from "react-hook-form";
import type { Problem } from "../../api/client";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogFooter } from "../../components/ui/dialog";
import { Input } from "../../components/ui/input";
import { SkeletonRows } from "../../components/ui/skeleton";
import { Switch } from "../../components/ui/switch";
import { toast } from "../../components/ui/toast";
import { fieldErrors, toProblem } from "../../lib/problem";
import { StaleNote, useStaleGuard } from "../../lib/useStaleGuard";
import { CopiesScope, saveOnCopies, useCopies } from "../fleet/copies";
import { useInstance } from "../fleet/instance";
import { useFleetInstances } from "../fleet/lists";
import { RunsOnBody } from "../fleet/listUtil";
import { ShareCard } from "../fleet/ShareCard";
import { saveDNSCredential, useDNSProviders, type DNSCredential, type DNSField, type DNSProvider } from "./api";
import { ProviderPicker } from "./ProviderPicker";

type Values = { name: string; provider: string; replace: boolean; values: Record<string, string> };

const toValues = (c?: DNSCredential): Values => ({ name: c?.name ?? "", provider: c?.provider ?? "", replace: !c, values: {} });

/** Setup guide of the provider in the lego documentation (npme uses lego for DNS challenges). */
export function legoDocsURL(code: string): string {
  return `https://go-acme.github.io/lego/dns/${encodeURIComponent(code)}/`;
}

/** Field errors ("values.CF_DNS_API_TOKEN", "name") next to the inputs; the rest in the alert. */
function placeErrors(p: Problem): { fields: Record<string, string>; alert: Problem | null } {
  // The API hint names the API endpoint; here the setup guide link sits right above.
  if (p.code === "dns_credentials_invalid") {
    return { fields: {}, alert: { ...p, hint: "The provider did not accept these settings. Compare them with the setup guide of the provider, then save again." } };
  }
  if (p.code === "name_taken") return { fields: { name: [p.detail, p.hint].filter(Boolean).join(" ") }, alert: null };
  const fields: Record<string, string> = {};
  let other = false;
  for (const [k, msg] of Object.entries(fieldErrors(p))) {
    if (k === "name" || k === "provider" || k.startsWith("values.")) fields[k] = msg;
    else other = true;
  }
  if (Object.keys(fields).length > 0 && !other) return { fields, alert: { status: p.status, code: p.code, detail: "Fix the fields marked in red, then save again." } };
  return { fields, alert: p };
}

/** Password input with a show/hide button. FormField's id and aria props land on the input. */
function SecretInput({ label, ...props }: ComponentProps<"input"> & { label: string }) {
  const [shown, setShown] = useState(false);
  return (
    <div className="relative">
      <Input type={shown ? "text" : "password"} autoComplete="new-password" spellCheck={false} mono className="pr-10" {...props} />
      <button
        type="button"
        onClick={() => setShown((s) => !s)}
        className="absolute top-0.5 right-0.5 grid size-8 place-items-center rounded-md text-muted hover:bg-raised hover:text-ink"
        aria-label={shown ? `Hide ${label}` : `Show ${label}`}
        aria-pressed={shown}
      >
        {shown ? <EyeOff className="size-4" aria-hidden /> : <Eye className="size-4" aria-hidden />}
      </button>
    </div>
  );
}

/** A setting of the provider. Credentials are password inputs with a show button. */
function SettingInput({ field, secret, form, error }: { field: DNSField; secret: boolean; form: UseFormReturn<Values>; error?: string }) {
  return (
    <FormField label={<span className="font-mono text-[13px]">{field.name}</span>} help={field.description || undefined} error={error}>
      {secret ? (
        <SecretInput label={field.name} {...form.register(`values.${field.name}`)} />
      ) : (
        <Input autoComplete="off" spellCheck={false} mono {...form.register(`values.${field.name}`)} />
      )}
    </FormField>
  );
}

function ProviderSettings({ provider, form, errors }: { provider: DNSProvider; form: UseFormReturn<Values>; errors: Record<string, string> }) {
  const additional = provider.additional ?? [];
  const extraError = additional.some((f) => errors[`values.${f.name}`]);
  return (
    <div className="space-y-4">
      <div className="space-y-4 rounded-lg border border-line bg-canvas/50 p-3.5">
        {(provider.credentials ?? []).map((f) => (
          <SettingInput key={f.name} field={f} secret form={form} error={errors[`values.${f.name}`]} />
        ))}
        {(provider.credentials ?? []).length === 0 && <p className="text-sm text-muted">This provider needs no login settings.</p>}
      </div>
      {additional.length > 0 && (
        <details className="group rounded-lg border border-line" open={extraError || undefined}>
          <summary className="flex cursor-pointer items-center gap-2 rounded-lg px-3.5 py-2.5 text-sm font-medium select-none hover:bg-raised/50 [&::-webkit-details-marker]:hidden">
            <ChevronRight className="size-4 text-muted transition-transform group-open:rotate-90" aria-hidden />
            Optional settings
            <span className="font-normal text-muted">({additional.length})</span>
          </summary>
          <div className="space-y-4 border-t border-line p-3.5">
            <p className="text-[13px] text-muted">Leave these empty to use the defaults.</p>
            {additional.map((f) => (
              <SettingInput key={f.name} field={f} secret={false} form={form} error={errors[`values.${f.name}`]} />
            ))}
          </div>
        </details>
      )}
    </div>
  );
}

function CredentialForm({
  credential,
  provider: presetProvider,
  providers,
  onDone,
}: {
  credential?: DNSCredential;
  provider?: string;
  providers: DNSProvider[];
  onDone: (saved: DNSCredential) => void;
}) {
  const id = credential?.id;
  const inst = useInstance();
  const fleet = useFleetInstances();
  const copies = useCopies();
  const preset = !credential && providers.some((p) => p.code === presetProvider) ? presetProvider : undefined;
  const form = useForm<Values>({ defaultValues: preset ? { ...toValues(), provider: preset } : toValues(credential) });
  const [providerCode, replaceOn] = useWatch({ control: form.control, name: ["provider", "replace"] });
  const provider = providers.find((p) => p.code === providerCode);
  // A new provider has none of the stored settings, so its values must be entered.
  const providerChanged = Boolean(credential) && providerCode !== credential?.provider;
  const replace = replaceOn || providerChanged;
  const [picking, setPicking] = useState(!credential && !preset);
  const replaceId = useId();
  const [problem, setProblem] = useState<Problem | null>(null);
  const [pending, setPending] = useState(false);
  const guard = useStaleGuard(form, credential?.updated_at, () => toValues(credential), pending);
  const placed = useMemo(() => (problem ? placeErrors(problem) : null), [problem]);
  const err = (k: string) => (k === "name" ? form.formState.errors.name?.message : undefined) ?? placed?.fields[k];

  const submit = form.handleSubmit(async (v) => {
    setProblem(null);
    const p = providers.find((x) => x.code === v.provider);
    if (!p) {
      setProblem({ status: 0, code: "invalid_input", detail: "Choose a DNS provider." });
      return;
    }
    // Only the settings of the chosen provider, without empty ones (the API ignores those anyway).
    const known = new Set([...(p.credentials ?? []), ...(p.additional ?? [])].map((f) => f.name));
    const values = Object.fromEntries(Object.entries(v.values).filter(([k, val]) => known.has(k) && val.trim() !== ""));
    if (replace && (p.credentials ?? []).length > 0 && !(p.credentials ?? []).some((f) => values[f.name])) {
      setProblem({ status: 0, code: "invalid_input", detail: "Enter at least one login setting.", hint: "Which ones you need depends on your account; the provider's setup guide lists them." });
      return;
    }
    setPending(true);
    try {
      const body = { name: v.name.trim(), provider: v.provider, ...(replace ? { values } : {}) };
      const r = await saveDNSCredential(body, id, inst);
      // The other identical copies of a grouped row get the same change.
      if (id) await saveOnCopies(copies, (c) => saveDNSCredential(body, c.id, c.ref), fleet.nameOf(inst));
      toast({ title: id ? "DNS credential saved" : "DNS credential added", description: r.dns_credential.name });
      onDone(r.dns_credential);
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setPending(false);
    }
  });

  return (
    // stopPropagation: React passes events up through portals, so a submit here would also submit a form around the dialog.
    <form
      noValidate
      onSubmit={(e) => {
        e.stopPropagation();
        void submit(e);
      }}
      className="space-y-5"
    >
      <CopiesScope />
      {guard.stale && <StaleNote what="DNS credential" onReload={guard.reload} />}
      <FormField label="Name" required help='A name you recognise when you pick it for a certificate, for example "Cloudflare main".' error={err("name")}>
        <Input autoFocus={Boolean(credential || preset)} placeholder="Cloudflare main" {...form.register("name", { validate: (v) => v.trim() !== "" || "Enter a name." })} />
      </FormField>

      <Controller
        control={form.control}
        name="provider"
        rules={{ validate: (v) => v !== "" || "Choose a DNS provider." }}
        render={({ field, fieldState }) =>
          picking || !provider ? (
            <FormField
              label="DNS provider"
              required
              error={fieldState.error?.message ?? err("provider")}
              help="The company that hosts the DNS of your domain (where you manage its records)."
            >
              <ProviderPicker
                providers={providers}
                value={field.value}
                autoFocus={!credential}
                onChange={(code) => {
                  field.onChange(code);
                  setPicking(false);
                  // The picker unmounts: continue at the first setting (or the name when editing without new values).
                  const first = providers.find((p) => p.code === code)?.credentials?.[0]?.name;
                  requestAnimationFrame(() => (first && (!credential || replaceOn || code !== credential.provider) ? form.setFocus(`values.${first}`) : form.setFocus("name")));
                }}
              />
            </FormField>
          ) : (
            <div>
              <p className="mb-1.5 text-sm font-medium">DNS provider</p>
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 rounded-lg border border-line px-3 py-2">
                <span className="text-sm font-medium">{provider.name}</span>
                <span className="font-mono text-[12px] text-muted">{provider.code}</span>
                <Button variant="ghost" size="sm" className="ml-auto" onClick={() => setPicking(true)}>
                  Change
                </Button>
              </div>
              <p className="mt-1.5 flex flex-wrap gap-x-4 gap-y-1 text-[13px]">
                <a href={legoDocsURL(provider.code)} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 text-accent hover:underline">
                  Setup guide for {provider.name}
                  <ExternalLink className="size-3.5" aria-hidden />
                </a>
                {provider.url && (
                  <a href={provider.url} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 text-muted hover:text-ink hover:underline">
                    Provider website
                    <ExternalLink className="size-3.5" aria-hidden />
                  </a>
                )}
              </p>
            </div>
          )
        }
      />

      {credential && provider && (
        <div className="rounded-lg border border-line p-3.5">
          <div className="flex items-start justify-between gap-4">
            <div className="min-w-0">
              <label htmlFor={replaceId} className="text-sm font-medium">
                Replace values
              </label>
              <p id={`${replaceId}-help`} className="mt-0.5 text-[13px] text-muted">
                {providerChanged
                  ? "A different provider needs its own settings: enter them below."
                  : replace
                    ? "All stored values are replaced: enter every setting again, also the ones that stay the same."
                    : "Off: only the name changes and the stored values stay."}
              </p>
            </div>
            <Controller
              control={form.control}
              name="replace"
              render={({ field }) => (
                <Switch
                  id={replaceId}
                  checked={replace}
                  disabled={providerChanged}
                  onCheckedChange={field.onChange}
                  aria-describedby={`${replaceId}-help`}
                  className="mt-0.5"
                />
              )}
            />
          </div>
          {!replace && (
            <p className="mt-3 flex flex-wrap items-center gap-1.5 text-[13px] text-muted">
              Stored:
              {(credential.fields ?? []).map((f) => (
                <span key={f} className="rounded bg-raised px-1.5 py-0.5 font-mono text-[12px] text-ink">
                  {f}
                </span>
              ))}
            </p>
          )}
        </div>
      )}

      {provider && !picking && replace && (
        <div>
          <p className="mb-3 text-[13px] text-muted">
            Fill in the settings your account uses; names that say “Alias to …” mean the same setting, so one of them is enough. npme stores the values
            encrypted and never shows them again.
          </p>
          <ProviderSettings provider={provider} form={form} errors={placed?.fields ?? {}} />
        </div>
      )}

      <ProblemAlert problem={placed?.alert ?? null} fields={[]} />
      <DialogFooter>
        <DialogClose asChild>
          <Button variant="secondary">Cancel</Button>
        </DialogClose>
        <Button type="submit" pending={pending}>
          {id ? "Save DNS credential" : "Add DNS credential"}
        </Button>
      </DialogFooter>
    </form>
  );
}

function DialogForm({
  credential,
  provider,
  onSaved,
  onOpenChange,
}: {
  credential?: DNSCredential;
  provider?: string;
  onSaved?: (c: DNSCredential) => void;
  onOpenChange: (o: boolean) => void;
}) {
  const providers = useDNSProviders();
  if (providers.isPending) return <SkeletonRows />;
  if (providers.isError) return <ProblemAlert problem={toProblem(providers.error)} />;
  return (
    <>
      <CredentialForm
        credential={credential}
        provider={provider}
        providers={providers.data}
        onDone={(c) => {
          onSaved?.(c);
          onOpenChange(false);
        }}
      />
      {credential && !credential.fleet_managed && <ShareCard kind="dns_credential" id={credential.id} />}
    </>
  );
}

/**
 * Add (credential undefined) or edit a DNS credential. onSaved gets the saved credential (the certificate form selects it).
 * provider (add only) preselects a provider code, e.g. the one the setup wizard asked for.
 * pickInstance (list page only): a new credential asks "Runs on" on a controller with All selected; without it the
 * dialog works on the instance of the surrounding InstanceProvider.
 * The values live only in this form; they are never cached and the API never returns them.
 */
export function DNSCredentialDialog({
  open,
  onOpenChange,
  credential,
  provider,
  pickInstance = false,
  onSaved,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  credential?: DNSCredential;
  provider?: string;
  pickInstance?: boolean;
  onSaved?: (c: DNSCredential) => void;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        title={credential ? `Edit "${credential.name}"` : "Add DNS credential"}
        description="Lets npme create the temporary DNS record that proves to Let's Encrypt that you own the domain (DNS challenge)."
        className="max-w-lg"
      >
        {open &&
          (pickInstance && !credential ? (
            <RunsOnBody create>
              <DialogForm provider={provider} onSaved={onSaved} onOpenChange={onOpenChange} />
            </RunsOnBody>
          ) : (
            <DialogForm key={credential?.id ?? `new-${provider ?? ""}`} credential={credential} provider={provider} onSaved={onSaved} onOpenChange={onOpenChange} />
          ))}
      </DialogContent>
    </Dialog>
  );
}
