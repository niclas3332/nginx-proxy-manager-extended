import { Plus, ShieldAlert } from "lucide-react";
import { useState, type FormEvent } from "react";
import type { Problem } from "../../api/client";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogFooter } from "../../components/ui/dialog";
import { Input } from "../../components/ui/input";
import { RadioCards } from "../../components/ui/radio-cards";
import { Select } from "../../components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { formatDateTime } from "../../lib/format";
import { can, type Grant, type ResourceKind } from "../../lib/grants";
import { fieldErrors, toProblem } from "../../lib/problem";
import { useApps } from "../apps/api";
import { NewAppDialog } from "../apps/NewAppDialog";
import { NewSiteDialog } from "../sites/NewSiteDialog";
import { useMe } from "../auth/useMe";
import { useHosts } from "../hosts/api";
import { useSites } from "../sites/api";
import { useInstance } from "../fleet/instance";
import { RunsOnBody } from "../fleet/listUtil";
import { createToken, useTokenPresets, useTokenScopes, type CreatedToken, type Preset, type TokenInput } from "./api";
import { choicesProblem, choicesToGrants, GrantEditor, SensitiveNote, type GrantChoices } from "./GrantEditor";

type Expiry = "never" | "30" | "90" | "365" | "date";

const expiryOptions: { value: Expiry; label: string }[] = [
  { value: "never", label: "Never" },
  { value: "30", label: "In 30 days" },
  { value: "90", label: "In 90 days" },
  { value: "365", label: "In 1 year" },
  { value: "date", label: "On a date…" },
];

/** Local date as yyyy-mm-dd (the value format of <input type="date">). */
function isoDay(d: Date): string {
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}

/** Expiry time of a choice; a picked date means the end of that day (local time). null = never, undefined = no date yet. */
function expiryTime(e: Expiry, date: string, now: number): Date | null | undefined {
  if (e === "never") return null;
  if (e === "date") return date ? new Date(`${date}T23:59:59`) : undefined;
  return new Date(now + Number(e) * 24 * 3600 * 1000);
}

// The API hints for these codes name request fields; the form says it in its own words next to the expiry field.
const expiryErrors: Record<string, string> = {
  expiry_required: "The new token needs an expiry (tokens on another instance, or created with a token, cannot be unlimited).",
  expiry_exceeds_parent: "Pick an expiry no later than the expiry of the token you are logged in with.",
  expiry_in_past: "Pick a date in the future.",
};

/** Expiry note of a token created on another instance (the creator there is the controller's fleet token). */
const controllerNote = "Tokens created through the controller must expire.";

/** "3 scopes on one site", "4 scopes on all resources" — what a preset gives, in one line. */
function presetSummary(p: Preset): string {
  const grants = p.grants ?? [];
  const n = new Set(grants.map((g) => g.scope)).size;
  const where = grants.every((g) => g.kind === "*") ? "all resources" : grants.some((g) => g.id === "") ? `one ${grants[0].kind}` : "some resources";
  return `${n} ${n === 1 ? "scope" : "scopes"} on ${where}`;
}

function PresetScopes({ preset }: { preset: Preset }) {
  return (
    <div className="rounded-lg bg-raised/50 px-3 py-2.5">
      <p className="mb-2 text-[13px] font-medium">{preset.name} grants</p>
      <ul className="flex flex-wrap gap-1.5">
        {(preset.grants ?? []).map((g) => (
          <li key={g.scope}>
            <Badge tone={g.sensitive ? "warn" : "neutral"} className="font-mono" title={g.sensitive ? "Sensitive scope" : undefined}>
              {g.sensitive && <ShieldAlert className="size-3" aria-hidden />}
              {g.scope}
              {g.sensitive && <span className="sr-only"> (sensitive)</span>}
            </Badge>
          </li>
        ))}
      </ul>
    </div>
  );
}

function CreateTokenForm({ onCreated }: { onCreated: (t: CreatedToken) => void }) {
  const inst = useInstance();
  const me = useMe().data;
  const own: Grant[] = me?.grants ?? [];
  const remote = inst !== null;
  // On another instance the creator is the fleet token there, so the new token needs an expiry as well.
  const viaToken = me?.kind === "token" || remote;
  const presets = useTokenPresets();
  const scopes = useTokenScopes();
  const hosts = useHosts();
  const sites = useSites(can(own, "sites:read", "any"));
  const apps = useApps();

  const [now] = useState(() => Date.now());
  const [name, setName] = useState("");
  const [expiry, setExpiry] = useState<Expiry>("90");
  const [expiryTouched, setExpiryTouched] = useState(false);
  const [date, setDate] = useState("");
  const [mode, setMode] = useState<"preset" | "custom">("preset");
  const [preset, setPreset] = useState<string>("");
  const [resourceId, setResourceId] = useState("");
  const [creatingTarget, setCreatingTarget] = useState(false);
  const [choices, setChoices] = useState<GrantChoices>({});
  const [errors, setErrors] = useState<{ name?: string; expiry?: string; resource?: string; grants?: string }>({});
  const [problem, setProblem] = useState<Problem | null>(null);
  const [pending, setPending] = useState(false);

  const picked = presets.data?.find((p) => p.id === preset);
  // deploy-site and deploy-app: the grants with id "" apply to one site or app the user picks.
  const resourceKind = (picked?.grants ?? []).find((g) => g.id === "")?.kind;
  const forApp = resourceKind === "app";
  const targets = forApp ? apps : sites;
  const until = expiryTime(expiry, date, now);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const errs: typeof errors = {};
    if (!name.trim()) errs.name = "Enter a name.";
    if (until === undefined) errs.expiry = "Pick a date.";
    if (mode === "preset" && !picked) errs.grants = "Pick a preset.";
    if (mode === "preset" && resourceKind && !resourceId) errs.resource = forApp ? "Choose an app." : "Choose a site.";
    if (mode === "custom") errs.grants = choicesProblem(choices) ?? undefined;
    setErrors(errs);
    setProblem(null);
    if (Object.values(errs).some(Boolean)) return;

    const body: TokenInput = { name: name.trim(), ...(until ? { expires_at: until.toISOString() } : {}) };
    if (mode === "preset") {
      body.preset = preset;
      if (resourceKind) body.preset_resource_id = resourceId;
    } else {
      body.grants = choicesToGrants(choices);
    }
    setPending(true);
    try {
      onCreated(await createToken(body, inst));
    } catch (err) {
      const p = toProblem(err);
      const expiryMsg = expiryErrors[p.code];
      const nameMsg = fieldErrors(p).name;
      if (expiryMsg || nameMsg) {
        setErrors({ expiry: expiryMsg, name: nameMsg });
        setProblem({ status: p.status, code: p.code, detail: "Fix the fields marked in red, then create the token again." });
      } else {
        setProblem(p);
      }
    } finally {
      setPending(false);
    }
  };

  return (
    <form noValidate onSubmit={submit} className="space-y-5">
      <div className="grid gap-4 sm:grid-cols-2">
        <FormField label="Name" required error={errors.name} help="Tells you later which program uses the token, like “deploy script” or “Grafana”.">
          <Input autoFocus maxLength={100} value={name} onChange={(e) => setName(e.target.value)} placeholder="deploy script" />
        </FormField>
        <div className="space-y-2">
          <FormField
            label="Expires"
            required
            error={errors.expiry}
            help={
              until
                ? `Stops working on ${formatDateTime(until.getTime())}.${remote ? ` ${controllerNote}` : ""}`
                : remote
                  ? controllerNote
                  : viaToken
                  ? "You are logged in with a token, so the new token must expire, no later than your own."
                  : "The token works until you revoke it. An expiry limits the damage if it leaks."
            }
          >
            <Select
              value={expiry}
              onValueChange={(v) => {
                setExpiry(v as Expiry);
                setExpiryTouched(true);
              }}
              options={expiryOptions.map((o) => ({ ...o, disabled: o.value === "never" && viaToken }))}
            />
          </FormField>
          {expiry === "date" && (
            <Input type="date" aria-label="Expiry date" min={isoDay(new Date(now))} value={date} onChange={(e) => setDate(e.target.value)} />
          )}
        </div>
      </div>

      <div>
        <h3 className="text-sm font-medium">Scopes</h3>
        <p className="mt-0.5 mb-3 text-[13px] text-muted">
          What the token may do. A scope is one permission, like <span className="font-mono">hosts:read</span>. A token never gets more than your own login. Start from a preset, or pick each scope yourself.
        </p>
        <Tabs value={mode} onValueChange={(v) => setMode(v as "preset" | "custom")}>
          <TabsList aria-label="How to choose scopes">
            <TabsTrigger value="preset">Preset</TabsTrigger>
            <TabsTrigger value="custom">Custom</TabsTrigger>
          </TabsList>
          <TabsContent value="preset" className="mt-3 space-y-3">
            <QueryState query={presets}>
              {(list) => (
                <>
                  <RadioCards
                    aria-label="Preset"
                    value={preset}
                    onValueChange={(v) => {
                      setPreset(v);
                      setResourceId("");
                      // Deploy tokens live in CI secrets: through the controller a year is the default, else 90 days (they must expire).
                      if (remote && !expiryTouched) setExpiry(v.startsWith("deploy-") ? "365" : "90");
                    }}
                    options={list.map((p) => {
                      const grants = p.grants ?? [];
                      const sensitive = grants.filter((g) => g.sensitive).length;
                      return {
                        value: p.id,
                        title: p.name,
                        disabled: !grants.every((g) => can(own, g.scope, g.kind as ResourceKind | "*", g.id || "*")),
                        description: (
                          <>
                            <span className="block">{p.description}</span>
                            <span className="mt-1.5 flex flex-wrap items-center gap-1.5">
                              <span className="text-xs">{presetSummary(p)}</span>
                              {sensitive > 0 && (
                                <Badge tone="warn">
                                  <ShieldAlert className="size-3" aria-hidden />
                                  {sensitive} sensitive
                                </Badge>
                              )}
                            </span>
                          </>
                        ),
                      };
                    })}
                  />
                  {picked?.grants?.some((g) => g.sensitive) && <SensitiveNote />}
                  {picked && <PresetScopes preset={picked} />}
                  {picked && resourceKind && (
                    <FormField
                      label={forApp ? "App" : "Site"}
                      required
                      error={errors.resource}
                      help={
                        targets.isError
                          ? `Could not load the ${forApp ? "apps" : "sites"}: ${toProblem(targets.error).detail}`
                          : targets.data?.length === 0
                            ? forApp
                              ? "There are no apps you may see yet. Create one with New app."
                              : "There are no sites you may see yet. Create one with New site."
                            : forApp
                              ? "The app this token may deploy. Add the token to GitHub as repository secret NPME_DEPLOY_TOKEN or use it with npme deploy --app."
                              : "The static site this token may deploy. Add the token to GitHub as repository secret NPME_DEPLOY_TOKEN or use it with npme deploy."
                      }
                    >
                      <Select
                        value={resourceId || undefined}
                        onValueChange={setResourceId}
                        placeholder={targets.isPending ? (forApp ? "Loading apps…" : "Loading sites…") : forApp ? "Choose an app" : "Choose a site"}
                        disabled={!targets.data?.length}
                        options={[...(targets.data ?? [])]
                          .sort((a, b) => a.name.localeCompare(b.name))
                          .map((t) => ({
                            value: t.id,
                            label: t.name,
                            disabled: !(picked.grants ?? []).every((g) => can(own, g.scope, g.kind as ResourceKind | "*", g.id || t.id)),
                          }))}
                      />
                    </FormField>
                  )}
                  {picked && resourceKind && can(own, forApp ? "apps:write" : "sites:write", resourceKind as ResourceKind, "*") && (
                    <div className="-mt-2">
                      <Button variant="ghost" size="sm" onClick={() => setCreatingTarget(true)}>
                        <Plus aria-hidden />
                        {forApp ? "New app" : "New site"}
                      </Button>
                      {forApp ? (
                        <NewAppDialog open={creatingTarget} onOpenChange={setCreatingTarget} onCreated={(a) => setResourceId(a.id)} />
                      ) : (
                        <NewSiteDialog open={creatingTarget} onOpenChange={setCreatingTarget} onCreated={(x) => setResourceId(x.id)} />
                      )}
                    </div>
                  )}
                </>
              )}
            </QueryState>
          </TabsContent>
          <TabsContent value="custom" className="mt-3">
            <QueryState query={scopes}>
              {(list) => <GrantEditor scopes={list} value={choices} onChange={setChoices} own={own} hosts={hosts} sites={sites} apps={apps} />}
            </QueryState>
          </TabsContent>
        </Tabs>
        {errors.grants && <p className="mt-2 text-[13px] text-danger">{errors.grants}</p>}
      </div>

      <ProblemAlert problem={problem} fields={["name"]} />
      <DialogFooter>
        <DialogClose asChild>
          <Button variant="secondary">Cancel</Button>
        </DialogClose>
        <Button type="submit" pending={pending}>
          Create token
        </Button>
      </DialogFooter>
    </form>
  );
}

/** Name, expiry and permissions of a new token. onCreated gets the answer with the plaintext token (shown once). */
export function CreateTokenDialog({ open, onOpenChange, onCreated }: { open: boolean; onOpenChange: (o: boolean) => void; onCreated: (t: CreatedToken) => void }) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent wide className="min-w-0" title="New API token" description="A token lets a script or another program use the npme API without your password.">
        {/* Runs on (All on a controller): the form works on the picked instance and starts fresh for each one. */}
        {open && (
          <RunsOnBody create>
            <CreateTokenForm onCreated={onCreated} />
          </RunsOnBody>
        )}
      </DialogContent>
    </Dialog>
  );
}
