import { CopyButton } from "../../components/CopyButton";
import { QueryState } from "../../components/QueryState";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Skeleton } from "../../components/ui/skeleton";
import { toast } from "../../components/ui/toast";
import { saveOidcSettings, type OidcSettings } from "../auth/oidc";
import { useCan } from "../auth/useMe";
import { qk } from "../../api/keys";
import {
  FfOwn,
  FfText,
  FfTextarea,
  FleetSaveBar,
  FleetScope,
  FleetStale,
  keepSecret,
  ownSwitch,
  ownText,
  SecretControl,
  secretRequired,
  secretText,
  secretToSend,
  useFleetForm,
  type SecretValue,
} from "../fleet/FleetForm";

type Values = {
  enabled: boolean;
  issuer: string;
  client_id: string;
  display_name: string;
  secret: SecretValue;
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
  secret: keepSecret,
  oidc_only: s.oidc_only,
  required_groups: (s.required_groups ?? []).join("\n"),
  groups_claim: s.groups_claim,
});

/**
 * Provider, client, secret, "on" and "only OIDC" belong to each instance (its own redirect URI and client at the
 * provider, a link on each instance): edited per instance under All. Label and group rules are one value for all.
 */
const own = ["enabled", "issuer", "client_id", "secret", "oidc_only"] as const;

function OidcBody() {
  const can = useCan();
  const readOnly = !can("settings:write", "*");
  const form = useFleetForm<OidcSettings, Values>({
    op: "get-oidc-settings",
    queryKey: qk.oidcSettings,
    what: "Single sign-on settings",
    toValues,
    own,
    validate: { secret: secretRequired("Enter the secret.") },
    write: async (ref, v) => {
      const res = await saveOidcSettings(
        {
          enabled: v.enabled,
          issuer: v.issuer.trim(),
          client_id: v.client_id.trim(),
          display_name: v.display_name.trim(),
          client_secret: secretToSend(v.secret),
          oidc_only: v.oidc_only,
          required_groups: groupList(v.required_groups),
          groups_claim: v.groups_claim.trim(),
        },
        ref,
      );
      if (res.deleted_links > 0) toast({ title: `${res.deleted_links} link${res.deleted_links === 1 ? "" : "s"} of another provider deleted`, tone: "warn" });
    },
  });
  const storedSecret = new Map(form.rows.map((r) => [r.id, r.body.client_secret_set]));
  const label = form.field("display_name").value || "Single sign-on";
  return (
    <QueryState query={form.query} loading={<Skeleton className="h-40" />} isEmpty={() => false}>
      {() => (
        <form noValidate onSubmit={(e) => e.preventDefault()} className="space-y-5">
          <FleetScope form={form} />
          <FleetStale form={form} what="configuration" />
          <fieldset disabled={readOnly} className="min-w-0 space-y-5">
            <FfOwn
              own={form.own("enabled")}
              label="Sign in with a provider"
              help="Shows a button on the login page. Saving with this on loads the provider's discovery document."
              control={ownSwitch}
            />
            <div className="grid gap-5 sm:grid-cols-2">
              <FfOwn own={form.own("issuer")} label="Issuer URL" help="https, for example https://auth.example.com" control={ownText({ mono: true })} />
              <FfOwn own={form.own("client_id")} label="Client ID" control={ownText({ mono: true })} />
              <FfText
                field={form.field("display_name")}
                label="Button label"
                maxLength={40}
                format={(v) => v || "Single sign-on"}
                help="Shown as “Sign in with …”. Empty = Single sign-on."
              />
              <FfOwn
                own={form.own("secret")}
                label="Client secret"
                format={secretText}
                help="Never shown again after saving. Leave it as it is to keep the stored one."
                control={(item, aria) => (
                  <SecretControl item={item} stored={storedSecret.get(item.id) ?? false} ariaLabel={`New ${aria || "client secret"}`} removeText="The secret will be removed (public client with PKCE only)." />
                )}
              />
            </div>
            <div className="grid gap-5 sm:grid-cols-2">
              <FfTextarea
                field={form.field("required_groups")}
                label="Required groups"
                mono
                rows={3}
                format={(v) => (v.trim() === "" ? "none (every linked identity)" : groupList(v).join(", "))}
                help="One group per line, up to 20. A sign-in needs one of them; empty = every linked identity may sign in. Groups give no extra rights: npme has one admin."
              />
              <FfText
                field={form.field("groups_claim")}
                label="Groups claim"
                mono
                maxLength={128}
                placeholder="groups"
                format={(v) => v || "groups"}
                help="Claim of the ID token or userinfo answer that lists the groups. Empty = groups."
              />
            </div>
            <FfOwn
              own={form.own("oidc_only")}
              label="Only sign in with OIDC"
              help={
                <>
                  Turns sign-in with password and passkey off: the login page shows only the {label} button. Needs an identity linked on the Account page
                  {form.rows.some((r) => r.ref !== null) && " of the instance's own UI (the link is a sign-in at the provider through its admin domain)"}. API tokens
                  keep working. If the provider is down, run <code className="font-mono">npme reset-admin</code> on the server: it turns this off.
                </>
              }
              control={ownSwitch}
            />
          </fieldset>
          <div>
            <p className="mb-1.5 text-sm font-medium">Redirect URI</p>
            <ul className="space-y-1.5">
              {form.rows.map((r) => (
                <li key={r.id}>
                  {form.scope.multi && <span className="mb-0.5 block text-[13px] text-muted">{r.name}</span>}
                  {r.body.redirect_uri ? (
                    <div className="flex items-center gap-1 rounded-md border border-line bg-canvas py-0.5 pr-0.5 pl-3">
                      <code className="min-w-0 flex-1 font-mono text-[13px] break-all">{r.body.redirect_uri}</code>
                      <CopyButton value={r.body.redirect_uri} label={`Copy redirect URI${form.scope.multi ? ` of ${r.name}` : ""}`} />
                    </div>
                  ) : (
                    <p className="text-[13px] text-muted">Not known yet: open npme through its admin domain.</p>
                  )}
                  {r.body.redirect_uri_note && <p className="mt-0.5 text-[13px] text-muted">{r.body.redirect_uri_note}</p>}
                </li>
              ))}
            </ul>
            <p className="mt-1.5 text-[13px] text-muted">
              Register this address at your provider. Single sign-on works only through the admin domain, not on the admin port.
            </p>
          </div>
          <FleetSaveBar
            form={form}
            label="Save"
            readOnly={readOnly}
            readOnlyText="You can see these settings, but changing them needs the settings:write permission."
            fields={["issuer", "client_id", "display_name", "required_groups", "groups_claim"]}
          />
        </form>
      )}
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
        <OidcBody />
      </CardContent>
    </Card>
  );
}
