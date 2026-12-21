import { Plus, TriangleAlert } from "lucide-react";
import { useState } from "react";
import { Controller, useForm } from "react-hook-form";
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
import { toast } from "../../components/ui/toast";
import { formatDateTime } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { saveOAuthSettings, useCreateOAuthClient, useDeleteOAuthClient, useOAuthClients, type OAuthClient, type OAuthSettings } from "../oauth/api";
import { qk } from "../../api/keys";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { FfList, FfSwitchRow, FleetSaveBar, FleetScope, FleetStale, useFleetAll, useFleetForm } from "../fleet/FleetForm";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider } from "../fleet/instance";
import { RunsOnBody } from "../fleet/listUtil";
import { rowKey, useLiveFleet } from "../fleet/lists";

type Values = { enabled: boolean; dynamic_registration: boolean; client_metadata_documents: boolean; mcp_cors_origins: string[] };

const toValues = (s: OAuthSettings): Values => ({
  enabled: s.enabled,
  dynamic_registration: s.dynamic_registration,
  client_metadata_documents: s.client_metadata_documents,
  mcp_cors_origins: s.mcp_cors_origins ?? [],
});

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

/** The form of a new client on the instance of the surrounding provider ("Runs on" under All). */
function CreateClientForm({ onCreated }: { onCreated: (c: { id: string; secret: string }) => void }) {
  const create = useCreateOAuthClient();
  const form = useForm<NewClient>({ defaultValues: { name: "", redirect_uris: [] } });
  const submit = form.handleSubmit(async (v) => {
    const res = await create.mutateAsync({ name: v.name.trim(), redirect_uris: v.redirect_uris }).catch(() => null);
    if (res) onCreated({ id: res.client.id, secret: res.client_secret });
  });
  return (
    <form noValidate onSubmit={submit} className="space-y-4">
      <FormField label="Name" required error={form.formState.errors.name?.message} help="Shown on the consent page and the Tokens page.">
        <Input autoComplete="off" maxLength={100} {...form.register("name", { validate: (v) => v.trim() !== "" || "Enter a name." })} />
      </FormField>
      <Controller
        control={form.control}
        name="redirect_uris"
        rules={{ validate: (v) => (v.length > 0 && v.length <= 10) || "Add 1 to 10 redirect URIs." }}
        render={({ field }) => (
          <FormField label="Redirect URIs" required error={form.formState.errors.redirect_uris?.message} help="https, http on localhost, or an app scheme. Type one and press Enter.">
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
  );
}

/** "Add client": a confidential client with a secret, shown once in the same dialog. Under All it asks where it runs. */
function CreateClient() {
  const all = useFleetAll();
  const [open, setOpen] = useState(false);
  const [created, setCreated] = useState<{ id: string; secret: string } | null>(null);
  const close = (o: boolean) => {
    setOpen(o);
    // The secret leaves memory with the dialog.
    if (!o) setCreated(null);
  };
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
          open && (
            <div className="space-y-4">
              <RunsOnBody create={all}>
                <CreateClientForm onCreated={setCreated} />
              </RunsOnBody>
            </div>
          )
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

/** The OAuth settings (of every instance under All) and the URLs of each instance. */
function OAuthForm() {
  const can = useCan();
  const readOnly = !can("settings:write", "*");
  const form = useFleetForm<OAuthSettings, Values>({
    op: "get-oauth-settings",
    queryKey: qk.oauthSettings,
    what: "MCP client settings",
    toValues,
    write: (ref, v) => saveOAuthSettings(v, ref),
  });
  return (
    <QueryState query={form.query} loading={<Skeleton className="h-40" />} isEmpty={() => false}>
      {() => (
        <form noValidate onSubmit={(e) => e.preventDefault()} className="space-y-5">
          <FleetScope form={form} />
          <FleetStale form={form} what="configuration" />
          <fieldset disabled={readOnly} className="min-w-0 space-y-5">
            <FfSwitchRow
              field={form.field("enabled")}
              label="Allow MCP clients to connect with OAuth"
              help="Off: every OAuth endpoint answers 404 and OAuth access tokens stop working. Works only through the admin domain."
            />
            <FfSwitchRow
              field={form.field("client_metadata_documents")}
              label="Clients identified by a metadata document"
              help="The client's ID is an https address; only its host is verified, not its name."
            />
            <FfSwitchRow field={form.field("dynamic_registration")} label="Clients may register themselves" help="For older MCP clients (RFC 7591). Their names are never verified." />
          </fieldset>
          {form.rows.map((r) => (
            <div key={r.id} className="space-y-1.5">
              {form.scope.multi && <p className="text-[13px] text-muted">{r.name}</p>}
              <div className="grid gap-5 sm:grid-cols-2">
                <UrlLine label="Issuer" value={r.body.issuer} />
                <UrlLine label="MCP URL" value={r.body.mcp_url} />
              </div>
            </div>
          ))}
          <fieldset disabled={readOnly} className="min-w-0">
            <FfList
              field={form.field("mcp_cors_origins")}
              label="Browser origins for /mcp"
              placeholder="http://localhost:6274"
              help="MCP browser mode, for example http://localhost:6274 for the MCP Inspector in direct mode. Listed origins may call /mcp with a token (never with cookies); any page on them can then use a token it holds. Empty = off. Works for API tokens too, also with OAuth off."
            />
          </fieldset>
          <FleetSaveBar
            form={form}
            label="Save"
            readOnly={readOnly}
            readOnlyText="You can see these settings, but changing them needs the settings:write permission."
            fields={["mcp_cors_origins"]}
          />
        </form>
      )}
    </QueryState>
  );
}

const pickClients = (b: unknown) => (b as { clients?: OAuthClient[] | null }).clients ?? [];

/** The clients of every instance (get-fleet-live list-oauth-clients); delete acts on the row's instance. */
function FleetClients() {
  const can = useCan();
  const { query, instances } = useLiveFleet<OAuthClient>("list-oauth-clients", {}, pickClients, { key: qk.oauthClients, refetchInterval: 60_000 });
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-medium">Known clients of every instance</h3>
        {can("settings:write", "*") && <CreateClient />}
      </div>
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
        <OAuthForm />
        {all ? <FleetClients /> : <Clients />}
      </CardContent>
    </Card>
  );
}
