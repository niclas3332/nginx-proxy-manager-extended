import { useId, useState } from "react";
import { Controller, useForm, useWatch } from "react-hook-form";
import type { Problem } from "../../api/client";
import { CopyButton } from "../../components/CopyButton";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { Skeleton } from "../../components/ui/skeleton";
import { Switch } from "../../components/ui/switch";
import { Textarea } from "../../components/ui/textarea";
import { toast } from "../../components/ui/toast";
import { fieldErrors, toProblem } from "../../lib/problem";
import { StaleNote, useStaleGuard } from "../../lib/useStaleGuard";
import { saveOidcSettings, useOidcSettings, type OidcSettings } from "../auth/oidc";
import { useCan } from "../auth/useMe";
import { qk } from "../../api/keys";
import { FleetSettings, type ApplySpec, type SettingField } from "../fleet/FleetSettings";
import { useInstance } from "../fleet/instance";
import { listText, onOff } from "../fleet/settingsOverview";

type Values = {
  enabled: boolean;
  issuer: string;
  client_id: string;
  display_name: string;
  /** keep = send nothing, replace = send secret, remove = send "" */
  secret_action: "keep" | "replace" | "remove";
  secret: string;
  oidc_only: boolean;
  /** one group per line */
  required_groups: string;
  groups_claim: string;
};

const groupList = (text: string) => [...new Set(text.split("\n").map((g) => g.trim()).filter(Boolean))];

const toValues = (s: OidcSettings): Values => ({
  enabled: s.enabled,
  issuer: s.issuer,
  client_id: s.client_id,
  display_name: s.display_name,
  secret_action: "keep",
  secret: "",
  oidc_only: s.oidc_only,
  required_groups: (s.required_groups ?? []).join("\n"),
  groups_claim: s.groups_claim,
});

function OidcForm({ saved, readOnly }: { saved: OidcSettings; readOnly: boolean }) {
  const id = useId();
  const inst = useInstance();
  const form = useForm<Values>({ defaultValues: toValues(saved) });
  const [problem, setProblem] = useState<Problem | null>(null);
  const [pending, setPending] = useState(false);
  // The secret is never returned, so the stored settings (without it) are the comparison base.
  const guard = useStaleGuard(form, JSON.stringify(toValues(saved)), () => toValues(saved), pending);
  const server = problem ? fieldErrors(problem) : {};
  const errors = form.formState.errors;
  const action = useWatch({ control: form.control, name: "secret_action" });
  const submit = form.handleSubmit(async (v) => {
    setProblem(null);
    setPending(true);
    try {
      const res = await saveOidcSettings({
        enabled: v.enabled,
        issuer: v.issuer.trim(),
        client_id: v.client_id.trim(),
        display_name: v.display_name.trim(),
        client_secret: v.secret_action === "replace" ? v.secret : v.secret_action === "remove" ? "" : undefined,
        oidc_only: v.oidc_only,
        required_groups: groupList(v.required_groups),
        groups_claim: v.groups_claim.trim(),
      }, inst);
      // Drop the secret from the form state right after the request.
      form.reset(toValues(res));
      toast({
        title: "Single sign-on settings saved",
        description: res.deleted_links > 0 ? `${res.deleted_links} link${res.deleted_links === 1 ? "" : "s"} of another provider deleted.` : undefined,
      });
    } catch (e) {
      setProblem(toProblem(e));
      form.setValue("secret", "");
    } finally {
      setPending(false);
    }
  });
  return (
    <form noValidate onSubmit={submit} className="space-y-5">
      {guard.stale && <StaleNote what="configuration" onReload={guard.reload} />}
      <fieldset disabled={readOnly} className="min-w-0 space-y-5">
        <div className="flex items-start justify-between gap-4">
          <div className="min-w-0">
            <label htmlFor={`${id}-enabled`} className="text-sm font-medium">
              Sign in with a provider
            </label>
            <p className="mt-0.5 text-[13px] text-muted">Shows a button on the login page. Saving with this on loads the provider's discovery document.</p>
          </div>
          <Controller
            control={form.control}
            name="enabled"
            render={({ field }) => (
              <Switch id={`${id}-enabled`} checked={field.value} onCheckedChange={field.onChange} disabled={readOnly} className="mt-0.5" />
            )}
          />
        </div>
        <div className="grid gap-5 sm:grid-cols-2">
          <FormField label="Issuer URL" error={errors.issuer?.message ?? server.issuer} help="https, for example https://auth.example.com">
            <Input mono autoComplete="off" {...form.register("issuer")} />
          </FormField>
          <FormField label="Client ID" error={errors.client_id?.message ?? server.client_id}>
            <Input mono autoComplete="off" {...form.register("client_id")} />
          </FormField>
          <FormField label="Button label" error={errors.display_name?.message ?? server.display_name} help="Shown as “Sign in with …”. Empty = Single sign-on.">
            <Input autoComplete="off" maxLength={40} {...form.register("display_name")} />
          </FormField>
          <div>
            <p className="mb-1.5 text-sm font-medium">Client secret</p>
            {action === "replace" ? (
              <div className="flex gap-2">
                <Input
                  type="password"
                  autoComplete="new-password"
                  aria-label="New client secret"
                  autoFocus
                  {...form.register("secret", { validate: (v) => v !== "" || form.getValues("secret_action") !== "replace" || "Enter the secret." })}
                />
                <Button
                  type="button"
                  variant="ghost"
                  onClick={() => {
                    form.setValue("secret_action", "keep", { shouldDirty: true });
                    form.setValue("secret", "");
                  }}
                >
                  Cancel
                </Button>
              </div>
            ) : action === "remove" ? (
              <div className="flex items-center gap-2 text-sm">
                <span>The secret will be removed (public client with PKCE only).</span>
                <Button type="button" variant="ghost" size="sm" onClick={() => form.setValue("secret_action", "keep", { shouldDirty: true })}>
                  Undo
                </Button>
              </div>
            ) : (
              <div className="flex flex-wrap items-center gap-2 text-sm">
                <span className="text-muted">{saved.client_secret_set ? "set" : "not set"}</span>
                <Button type="button" variant="secondary" size="sm" onClick={() => form.setValue("secret_action", "replace", { shouldDirty: true })}>
                  {saved.client_secret_set ? "Replace" : "Set"}
                </Button>
                {saved.client_secret_set && (
                  <Button type="button" variant="secondary" size="sm" onClick={() => form.setValue("secret_action", "remove", { shouldDirty: true })}>
                    Remove
                  </Button>
                )}
              </div>
            )}
            {errors.secret?.message && <p className="mt-1.5 text-[13px] text-danger">{errors.secret.message}</p>}
            <p className="mt-1.5 text-[13px] text-muted">Never shown again after saving. Leave it as it is to keep the stored one.</p>
          </div>
        </div>
        <div className="grid gap-5 sm:grid-cols-2">
          <FormField
            label="Required groups"
            error={server.required_groups}
            help="One group per line, up to 20. A sign-in needs one of them; empty = every linked identity may sign in. Groups give no extra rights: npme has one admin."
          >
            <Textarea mono rows={3} autoComplete="off" {...form.register("required_groups")} />
          </FormField>
          <FormField label="Groups claim" error={errors.groups_claim?.message ?? server.groups_claim} help="Claim of the ID token or userinfo answer that lists the groups. Empty = groups.">
            <Input mono autoComplete="off" maxLength={128} placeholder="groups" {...form.register("groups_claim")} />
          </FormField>
        </div>
        <div className="flex items-start justify-between gap-4">
          <div className="min-w-0">
            <label htmlFor={`${id}-only`} className="text-sm font-medium">
              Only sign in with OIDC
            </label>
            <p className="mt-0.5 text-[13px] text-muted">
              Turns sign-in with password and passkey off: the login page shows only the {saved.display_name || "Single sign-on"} button. Needs an identity
              linked on the Account page{inst !== null && " of this instance's own UI (the link is a sign-in at the provider through its admin domain)"}. API tokens keep working. If the provider is down, run <code className="font-mono">npme reset-admin</code> on the
              server: it turns this off.
            </p>
          </div>
          <Controller
            control={form.control}
            name="oidc_only"
            render={({ field }) => <Switch id={`${id}-only`} checked={field.value} onCheckedChange={field.onChange} disabled={readOnly} className="mt-0.5" />}
          />
        </div>
      </fieldset>
      <div>
        <p className="mb-1.5 text-sm font-medium">Redirect URI</p>
        {saved.redirect_uri ? (
          <div className="flex items-center gap-1 rounded-md border border-line bg-canvas py-0.5 pr-0.5 pl-3">
            <code className="min-w-0 flex-1 font-mono text-[13px] break-all">{saved.redirect_uri}</code>
            <CopyButton value={saved.redirect_uri} label="Copy redirect URI" />
          </div>
        ) : (
          <p className="text-[13px] text-muted">Not known yet: open npme through its admin domain.</p>
        )}
        <p className="mt-1.5 text-[13px] text-muted">
          Register this address at your provider.{saved.redirect_uri_note ? ` ${saved.redirect_uri_note}` : ""} Single sign-on works only through the admin domain, not on the admin port.
        </p>
      </div>
      <ProblemAlert problem={problem} fields={["issuer", "client_id", "display_name", "required_groups", "groups_claim"]} />
      {readOnly ? (
        <p className="text-[13px] text-muted">You can see these settings, but changing them needs the settings:write permission.</p>
      ) : (
        <div className="flex flex-wrap items-center gap-2">
          <Button type="submit" pending={pending} disabled={!form.formState.isDirty}>
            Save
          </Button>
          {form.formState.isDirty && (
            <Button
              variant="ghost"
              onClick={() => {
                form.reset();
                setProblem(null);
              }}
              disabled={pending}
            >
              Discard changes
            </Button>
          )}
        </div>
      )}
    </form>
  );
}

/**
 * The values of every instance under All. Provider, client and secret belong to each instance (its own redirect URI
 * and client at the provider), "only OIDC" needs a link on each instance: only the label and the group rules are
 * copied by "Apply to all instances"; the secret is never sent.
 */
const fleetFields: SettingField<OidcSettings>[] = [
  { label: "Sign in with a provider", text: (s) => onOff(s.enabled) },
  { label: "Issuer URL", text: (s) => s.issuer || "–" },
  { label: "Client ID", text: (s) => s.client_id || "–" },
  { label: "Client secret", text: (s) => (s.client_secret_set ? "set" : "not set") },
  { label: "Button label", text: (s) => s.display_name || "Single sign-on", shared: true },
  { label: "Required groups", text: (s) => listText(s.required_groups, "none (every linked identity)"), shared: true },
  { label: "Groups claim", text: (s) => s.groups_claim || "groups", shared: true },
  { label: "Only sign in with OIDC", text: (s) => onOff(s.oidc_only) },
];

const fleetApply: ApplySpec<OidcSettings> = {
  scope: "settings:write",
  put: (inst, t, s) =>
    saveOidcSettings(
      {
        enabled: t.enabled,
        issuer: t.issuer,
        client_id: t.client_id,
        display_name: s.display_name,
        oidc_only: t.oidc_only,
        required_groups: s.required_groups ?? [],
        groups_claim: s.groups_claim,
      },
      inst,
    ),
};

function OidcBody() {
  const can = useCan();
  const settings = useOidcSettings();
  return (
    <QueryState query={settings} loading={<Skeleton className="h-40" />}>
      {(s) => <OidcForm saved={s} readOnly={!can("settings:write", "*")} />}
    </QueryState>
  );
}

/** Settings card "Single sign-on (OIDC)". */
export function OidcCard() {
  const can = useCan();
  const allowed = can("tokens:read", "*");
  if (!allowed) return null;
  return (
    <Card>
      <CardHeader
        title="Single sign-on (OIDC)"
        description="Let users sign in with an OpenID Connect provider such as Authelia, Authentik or Keycloak. An account must be linked on the Account page first."
      />
      <CardContent>
        <FleetSettings op="get-oidc-settings" queryKey={qk.oidcSettings} what="single sign-on settings" fields={fleetFields} apply={fleetApply}>
          <OidcBody />
        </FleetSettings>
      </CardContent>
    </Card>
  );
}
