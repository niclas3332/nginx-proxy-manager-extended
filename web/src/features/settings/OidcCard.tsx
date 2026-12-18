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
import { toast } from "../../components/ui/toast";
import { fieldErrors, toProblem } from "../../lib/problem";
import { StaleNote, useStaleGuard } from "../../lib/useStaleGuard";
import { saveOidcSettings, useOidcSettings, type OidcSettings } from "../auth/oidc";
import { useCan } from "../auth/useMe";

type Values = {
  enabled: boolean;
  issuer: string;
  client_id: string;
  display_name: string;
  /** keep = send nothing, replace = send secret, remove = send "" */
  secret_action: "keep" | "replace" | "remove";
  secret: string;
};

const toValues = (s: OidcSettings): Values => ({
  enabled: s.enabled,
  issuer: s.issuer,
  client_id: s.client_id,
  display_name: s.display_name,
  secret_action: "keep",
  secret: "",
});

function OidcForm({ saved, readOnly }: { saved: OidcSettings; readOnly: boolean }) {
  const id = useId();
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
      });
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
      <ProblemAlert problem={problem} fields={["issuer", "client_id", "display_name"]} />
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

/** Settings card "Single sign-on (OIDC)". */
export function OidcCard() {
  const can = useCan();
  const allowed = can("tokens:read", "*");
  const settings = useOidcSettings(allowed);
  if (!allowed) return null;
  return (
    <Card>
      <CardHeader
        title="Single sign-on (OIDC)"
        description="Let users sign in with an OpenID Connect provider such as Authelia, Authentik or Keycloak. An account must be linked on the Account page first."
      />
      <CardContent>
        <QueryState query={settings} loading={<Skeleton className="h-40" />}>
          {(s) => <OidcForm saved={s} readOnly={!can("settings:write", "*")} />}
        </QueryState>
      </CardContent>
    </Card>
  );
}
