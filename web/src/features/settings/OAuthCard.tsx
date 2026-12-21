import { Plus, TriangleAlert } from "lucide-react";
import { useId, useState } from "react";
import { Controller, useForm } from "react-hook-form";
import type { Problem } from "../../api/client";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { CopyButton } from "../../components/CopyButton";
import { FormField } from "../../components/FormField";
import { ListInput } from "../../components/ListInput";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Dialog, DialogClose, DialogContent, DialogFooter, DialogTrigger } from "../../components/ui/dialog";
import { Input } from "../../components/ui/input";
import { Skeleton } from "../../components/ui/skeleton";
import { Switch } from "../../components/ui/switch";
import { toast } from "../../components/ui/toast";
import { formatDateTime } from "../../lib/format";
import { fieldErrors, toProblem } from "../../lib/problem";
import { StaleNote, useStaleGuard } from "../../lib/useStaleGuard";
import { useCan } from "../auth/useMe";
import {
  saveOAuthSettings,
  useCreateOAuthClient,
  useDeleteOAuthClient,
  useOAuthClients,
  useOAuthSettings,
  type OAuthClient,
  type OAuthSettings,
} from "../oauth/api";
import { qk } from "../../api/keys";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { FleetSettings, useFleetAll, type ApplySpec, type SettingField } from "../fleet/FleetSettings";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider, useInstance } from "../fleet/instance";
import { rowKey, useLiveFleet } from "../fleet/lists";
import { listText, onOff } from "../fleet/settingsOverview";

type Values = { enabled: boolean; dynamic_registration: boolean; client_metadata_documents: boolean; mcp_cors_origins: string[] };
type SwitchName = Exclude<keyof Values, "mcp_cors_origins">;

const toValues = (s: OAuthSettings): Values => ({
  enabled: s.enabled,
  dynamic_registration: s.dynamic_registration,
  client_metadata_documents: s.client_metadata_documents,
  mcp_cors_origins: s.mcp_cors_origins ?? [],
});

function SwitchRow({ label, help, checked, onChange, disabled }: { label: string; help: string; checked: boolean; onChange: (v: boolean) => void; disabled?: boolean }) {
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
      <Switch id={id} checked={checked} onCheckedChange={onChange} disabled={disabled} aria-describedby={`${id}-help`} className="mt-0.5" />
    </div>
  );
}

function UrlLine({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <p className="mb-1.5 text-sm font-medium">{label}</p>
      {value ? (
        <div className="flex items-center gap-1 rounded-md border border-line bg-canvas py-0.5 pr-0.5 pl-3">
          <code className="min-w-0 flex-1 font-mono text-[13px] break-all">{value}</code>
          <CopyButton value={value} label={`Copy ${label}`} />
        </div>
      ) : (
        <p className="text-[13px] text-muted">Not known yet: open npme through its admin domain.</p>
      )}
    </div>
  );
}

function DeleteClient({ client }: { client: OAuthClient }) {
  const del = useDeleteOAuthClient();
  return (
    <ConfirmDialog
      trigger={
        <Button variant="secondary" size="sm">
          Delete
        </Button>
      }
      title={`Delete client "${client.name || client.id}"?`}
      description={`Revokes ${client.active_grants} grant${client.active_grants === 1 ? "" : "s"}. The client must ask for access again.`}
      confirmLabel="Delete client"
      destructive
      onConfirm={() => del.mutateAsync(client.id).then(() => toast({ title: "Client deleted" }))}
      pending={del.isPending}
      problem={del.error ? toProblem(del.error) : null}
    />
  );
}

type NewClient = { name: string; redirect_uris: string[] };

/** "Add client": a confidential client with a secret, shown once in the same dialog. */
function CreateClient() {
  const create = useCreateOAuthClient();
  const [open, setOpen] = useState(false);
  const [created, setCreated] = useState<{ id: string; secret: string } | null>(null);
  const form = useForm<NewClient>({ defaultValues: { name: "", redirect_uris: [] } });
  const close = (o: boolean) => {
    setOpen(o);
    if (!o) {
      // The secret leaves memory with the dialog.
      setCreated(null);
      create.reset();
      form.reset();
    }
  };
  const submit = form.handleSubmit(async (v) => {
    const res = await create.mutateAsync({ name: v.name.trim(), redirect_uris: v.redirect_uris }).catch(() => null);
    if (res) setCreated({ id: res.client.id, secret: res.client_secret });
  });
  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogTrigger asChild>
        <Button variant="secondary" size="sm">
          <Plus aria-hidden />
          Add client
        </Button>
      </DialogTrigger>
      <DialogContent
        title={created ? "Client created" : "Add a client with a secret"}
        description={
          created
            ? "Enter the client ID and secret in the MCP client. It still asks for your approval on the consent page."
            : "For MCP clients that run on a server and keep a secret. They authenticate with client_secret_basic or client_secret_post."
        }
        onPointerDownOutside={(e) => created && e.preventDefault()}
        className="min-w-0"
      >
        {created ? (
          <div className="space-y-4">
            <div role="alert" className="flex gap-3 rounded-lg border border-warn/30 bg-warn-soft px-3.5 py-3 text-sm">
              <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden />
              <p>
                <span className="font-medium">You will not see this secret again.</span> npme stores only a hash of it. If you lose it, delete the
                client and add a new one.
              </p>
            </div>
            <UrlLine label="Client ID" value={created.id} />
            <UrlLine label="Client secret" value={created.secret} />
            <DialogFooter>
              <DialogClose asChild>
                <Button>I have copied the secret</Button>
              </DialogClose>
            </DialogFooter>
          </div>
        ) : (
          <form noValidate onSubmit={submit} className="space-y-4">
            <FormField label="Name" required error={form.formState.errors.name?.message} help="Shown on the consent page and the Tokens page.">
              <Input autoComplete="off" maxLength={100} {...form.register("name", { validate: (v) => v.trim() !== "" || "Enter a name." })} />
            </FormField>
            <Controller
              control={form.control}
              name="redirect_uris"
              rules={{ validate: (v) => (v.length > 0 && v.length <= 10) || "Add 1 to 10 redirect URIs." }}
              render={({ field }) => (
                <FormField
                  label="Redirect URIs"
                  required
                  error={form.formState.errors.redirect_uris?.message}
                  help="https, http on localhost, or an app scheme. Type one and press Enter."
                >
                  <ListInput value={field.value} onChange={field.onChange} placeholder="https://agent.example.com/oauth/callback" />
                </FormField>
              )}
            />
            <ProblemAlert problem={create.error ? toProblem(create.error) : null} fields={["name", "redirect_uris"]} />
            <DialogFooter>
              <DialogClose asChild>
                <Button variant="ghost">Cancel</Button>
              </DialogClose>
              <Button type="submit" pending={create.isPending}>
                Create client
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  );
}

function kindBadges(c: OAuthClient) {
  if (c.kind === "confidential") return <Badge tone="ok">created here, with secret</Badge>;
  return (
    <>
      <Badge>{c.kind === "cimd" ? "metadata document" : "registered"}</Badge>
      {c.kind === "cimd" && c.verified_host ? (
        <Badge tone="ok" dot>
          host {c.verified_host} verified
        </Badge>
      ) : (
        <Badge tone="warn">name not verified</Badge>
      )}
    </>
  );
}

function Clients() {
  const can = useCan();
  const clients = useOAuthClients();
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-medium">Known clients</h3>
        {can("settings:write", "*") && <CreateClient />}
      </div>
      <QueryState query={clients} empty={<p className="text-sm text-muted">No client has connected yet.</p>} loading={<Skeleton className="h-16" />}>
        {(list) => (
          <ul className="divide-y divide-line rounded-lg border border-line">
            {list.map((c) => (
              <li key={c.id} className="flex flex-wrap items-center justify-between gap-3 px-3 py-2.5">
                <div className="min-w-0">
                  <p className="flex flex-wrap items-center gap-1.5 text-sm font-medium">
                    <span className="truncate">{c.name || "(no name)"}</span>
                    {kindBadges(c)}
                  </p>
                  <p className="text-xs text-muted">
                    {(c.redirect_hosts ?? []).join(", ") || "no redirect"} · {c.active_grants} active grant{c.active_grants === 1 ? "" : "s"} ·{" "}
                    {c.last_used_at ? `last used ${formatDateTime(c.last_used_at)}` : "never used"}
                  </p>
                </div>
                {can("tokens:write", "*") && <DeleteClient client={c} />}
              </li>
            ))}
          </ul>
        )}
      </QueryState>
    </div>
  );
}

function OAuthForm({ saved, readOnly }: { saved: OAuthSettings; readOnly: boolean }) {
  const inst = useInstance();
  const form = useForm<Values>({ defaultValues: toValues(saved) });
  const [problem, setProblem] = useState<Problem | null>(null);
  const [pending, setPending] = useState(false);
  const guard = useStaleGuard(form, JSON.stringify(toValues(saved)), () => toValues(saved), pending);
  const submit = form.handleSubmit(async (v) => {
    setProblem(null);
    setPending(true);
    try {
      const res = await saveOAuthSettings(v, inst);
      form.reset(toValues(res));
      toast({ title: "MCP client settings saved" });
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setPending(false);
    }
  });
  const row = (name: SwitchName, label: string, help: string) => (
    <Controller
      control={form.control}
      name={name}
      render={({ field }) => <SwitchRow label={label} help={help} checked={field.value} onChange={field.onChange} disabled={readOnly} />}
    />
  );
  return (
    <form noValidate onSubmit={submit} className="space-y-5">
      {guard.stale && <StaleNote what="configuration" onReload={guard.reload} />}
      {row("enabled", "Allow MCP clients to connect with OAuth", "Off: every OAuth endpoint answers 404 and OAuth access tokens stop working. Works only through the admin domain.")}
      {row("client_metadata_documents", "Clients identified by a metadata document", "The client's ID is an https address; only its host is verified, not its name.")}
      {row("dynamic_registration", "Clients may register themselves", "For older MCP clients (RFC 7591). Their names are never verified.")}
      <div className="grid gap-5 sm:grid-cols-2">
        <UrlLine label="Issuer" value={saved.issuer} />
        <UrlLine label="MCP URL" value={saved.mcp_url} />
      </div>
      <Controller
        control={form.control}
        name="mcp_cors_origins"
        render={({ field }) => (
          <FormField
            label="Browser origins for /mcp"
            error={problem ? fieldErrors(problem).mcp_cors_origins : undefined}
            help="MCP browser mode, for example http://localhost:6274 for the MCP Inspector in direct mode. Listed origins may call /mcp with a token (never with cookies); any page on them can then use a token it holds. Empty = off. Works for API tokens too, also with OAuth off."
          >
            <ListInput value={field.value} onChange={field.onChange} placeholder="http://localhost:6274" />
          </FormField>
        )}
      />
      <ProblemAlert problem={problem} fields={["mcp_cors_origins"]} />
      {readOnly ? (
        <p className="text-[13px] text-muted">You can see these settings, but changing them needs the settings:write permission.</p>
      ) : (
        <Button type="submit" pending={pending} disabled={!form.formState.isDirty}>
          Save
        </Button>
      )}
    </form>
  );
}

/** The values of every instance under All; the switches and browser origins are the same kind of choice everywhere. */
const fleetFields: SettingField<OAuthSettings>[] = [
  { label: "Allow MCP clients to connect with OAuth", text: (s) => onOff(s.enabled), shared: true },
  { label: "Clients identified by a metadata document", text: (s) => onOff(s.client_metadata_documents), shared: true },
  { label: "Clients may register themselves", text: (s) => onOff(s.dynamic_registration), shared: true },
  { label: "Browser origins for /mcp", text: (s) => listText(s.mcp_cors_origins), shared: true },
  { label: "MCP URL", text: (s) => s.mcp_url || "not known yet" },
];

const fleetApply: ApplySpec<OAuthSettings> = {
  scope: "settings:write",
  put: (inst, _target, s) => saveOAuthSettings(toValues(s), inst),
};

const pickClients = (b: unknown) => (b as { clients?: OAuthClient[] | null }).clients ?? [];

/** The clients of every instance (get-fleet-live list-oauth-clients); delete acts on the row's instance. */
function FleetClients() {
  const can = useCan();
  const { query, instances } = useLiveFleet<OAuthClient>("list-oauth-clients", {}, pickClients, { key: qk.oauthClients, refetchInterval: 60_000 });
  return (
    <div className="space-y-2">
      <h3 className="text-sm font-medium">Known clients of every instance</h3>
      <p className="text-[13px] text-muted">To add a client with a secret, edit the settings of the instance it should connect to.</p>
      <InstanceBanners instances={instances} what="the MCP clients" />
      <QueryState query={query} empty={<p className="text-sm text-muted">No client has connected yet.</p>} loading={<Skeleton className="h-16" />}>
        {(list) => (
          <Table>
            <THead>
              <tr>
                <TH>Client</TH>
                <TH>Instance</TH>
                <TH className="hidden md:table-cell">Grants</TH>
                <TH>
                  <span className="sr-only">Actions</span>
                </TH>
              </tr>
            </THead>
            <TBody>
              {list.map((c) => (
                <TR key={rowKey(c)}>
                  <TD className="min-w-0">
                    <p className="flex flex-wrap items-center gap-1.5 text-sm font-medium">
                      <span className="truncate">{c.name || "(no name)"}</span>
                      {kindBadges(c)}
                    </p>
                    <p className="text-xs text-muted">
                      {(c.redirect_hosts ?? []).join(", ") || "no redirect"} · {c.last_used_at ? `last used ${formatDateTime(c.last_used_at)}` : "never used"}
                    </p>
                  </TD>
                  <TD className="text-[13px]">{c._instanceName}</TD>
                  <TD className="hidden text-[13px] tabular-nums md:table-cell">{c.active_grants}</TD>
                  <TD className="text-right">
                    {can("tokens:write", "*") && (
                      <InstanceProvider value={c._instance}>
                        <DeleteClient client={c} />
                      </InstanceProvider>
                    )}
                  </TD>
                </TR>
              ))}
            </TBody>
          </Table>
        )}
      </QueryState>
    </div>
  );
}

function OAuthBody() {
  const can = useCan();
  const settings = useOAuthSettings();
  return (
    <div className="space-y-6">
      <QueryState query={settings} loading={<Skeleton className="h-40" />}>
        {(s) => <OAuthForm saved={s} readOnly={!can("settings:write", "*")} />}
      </QueryState>
      <Clients />
    </div>
  );
}

/** Settings card "MCP clients (OAuth)". */
export function OAuthCard() {
  const can = useCan();
  const all = useFleetAll();
  const allowed = can("tokens:read", "*");
  if (!allowed) return null;
  return (
    <Card>
      <CardHeader
        title="MCP clients (OAuth)"
        description="MCP clients such as Claude or Cursor connect with a sign-in and a consent page instead of a pasted token. Each approval creates a token on the Tokens page."
      />
      <CardContent className="space-y-6">
        <FleetSettings op="get-oauth-settings" queryKey={qk.oauthSettings} what="MCP client settings" fields={fleetFields} apply={fleetApply}>
          <OAuthBody />
        </FleetSettings>
        {all && <FleetClients />}
      </CardContent>
    </Card>
  );
}
