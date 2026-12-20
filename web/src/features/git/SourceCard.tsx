import { Eraser, Hammer, KeyRound, Pencil, RefreshCw, Unplug } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { useForm, useWatch } from "react-hook-form";
import type { Problem } from "../../api/client";
import { CodeBlock } from "../../components/CodeBlock";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { toast } from "../../components/ui/toast";
import { formatDateTime, formatRelative } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { StaleNote, useStaleGuard } from "../../lib/useStaleGuard";
import { useCan } from "../auth/useMe";
import { useInstance } from "../fleet/instance";
import {
  familyOf,
  updateGitSource,
  useClearCache,
  useDeleteGitSource,
  useDetectSource,
  useRotateKey,
  useRotateWebhookSecret,
  useTriggerBuild,
  type GitSource,
  type Plan,
  type TargetKind,
} from "./api";
import { deployKeySteps, providerName, providerOf, toValues, updateBody, type SettingsValues } from "./model";
import { SecretOnce } from "./SecretOnce";
import { BuildSection, PreviewsSection, TriggersSection } from "./SettingsSections";
import { WebhookCard } from "./WebhookCard";

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[9rem_minmax(0,1fr)] gap-3 py-2">
      <dt className="text-[13px] text-muted">{label}</dt>
      <dd className="min-w-0 text-sm break-words">{children}</dd>
    </div>
  );
}

const When = ({ at }: { at?: string }) => (at ? <span title={formatDateTime(at)}>{formatRelative(at)}</span> : <span className="text-muted">–</span>);

/** Status of the source in one badge. */
export function SourceBadge({ source }: { source: GitSource }) {
  if (!source.enabled) return <Badge>Paused</Badge>;
  if (source.last_poll.error)
    return (
      <Badge tone="danger" dot>
        Polling fails
      </Badge>
    );
  const b = source.last_build;
  if (!b) return <Badge dot>Waiting for the first build</Badge>;
  if (b.status === "failed")
    return (
      <Badge tone="danger" dot>
        Last build failed
      </Badge>
    );
  if (b.status === "queued" || b.status === "running")
    return (
      <Badge tone="accent" dot>
        Building
      </Badge>
    );
  return (
    <Badge tone="ok" dot>
      Up to date
    </Badge>
  );
}

/** Connected repository: status, keys, webhook and the actions. */
export function SourceCard({ source, kind, onEdit, onDisconnected }: { source: GitSource; kind: TargetKind; onEdit: () => void; onDisconnected: () => void }) {
  const canScope = useCan();
  const can = (s: string) => canScope(`${familyOf(kind)}:${s}`, kind, source.target_id);
  const trigger = useTriggerBuild();
  const clear = useClearCache();
  const rotateKey = useRotateKey();
  const rotateHook = useRotateWebhookSecret();
  const del = useDeleteGitSource();
  const [newKey, setNewKey] = useState<string | null>(null);
  const [newSecret, setNewSecret] = useState<string | null>(null);
  const provider = providerOf(source.repo_url);
  const fail = (title: string) => (e: unknown) => {
    const p = toProblem(e);
    toast({ tone: "danger", title: p.detail ?? title, description: p.hint });
  };

  return (
    <Card>
      <CardHeader
        title="Git repository"
        description={<SourceBadge source={source} />}
        actions={
          <>
            {can("deploy") && (
              <Button
                variant="secondary"
                size="sm"
                pending={trigger.isPending}
                onClick={() =>
                  trigger.mutate(
                    { id: source.id },
                    { onSuccess: () => toast({ title: "Build queued", description: source.branch }), onError: fail("Could not start a build") },
                  )
                }
              >
                <Hammer aria-hidden />
                Build now
              </Button>
            )}
            {can("write") && (
              <Button variant="secondary" size="sm" onClick={onEdit}>
                <Pencil aria-hidden />
                Edit
              </Button>
            )}
          </>
        }
      />
      <CardContent className="space-y-4">
        <dl className="divide-y divide-line rounded-lg border border-line px-3.5">
          <Row label="Repository">
            <span className="font-mono text-[13px]">{source.repo_url}</span>
          </Row>
          <Row label="Production branch">
            <span className="font-mono text-[13px]">{source.branch}</span>
          </Row>
          <Row label="Last check">
            <span className="flex flex-wrap items-center gap-2">
              <When at={source.last_poll.at} />
              {source.poll_interval_seconds === 0 && <Badge>Polling off</Badge>}
              {source.last_poll.next_at && source.poll_interval_seconds > 0 && <span className="text-muted">next {formatRelative(source.last_poll.next_at)}</span>}
            </span>
            {source.last_poll.error && <p className="mt-1 text-danger">{source.last_poll.error}</p>}
          </Row>
          {source.host_key && (
            <Row label="Host key">
              <span className="font-mono text-[12.5px] break-all">{source.host_key.fingerprint}</span>
              <span className="ml-2 text-muted">{source.host_key.host}</span>
            </Row>
          )}
          {source.auth.kind === "ssh_key" && (
            <Row label="Deploy key">
              <span className="font-mono text-[12.5px] break-all">{source.key_fingerprint}</span>
            </Row>
          )}
          {source.auth.kind === "token" && <Row label="Access token">Stored (user {source.auth.token_username || "x-access-token"})</Row>}
          <Row label="Webhook">
            {source.webhook.enabled ? (
              (source.webhook.urls ?? []).length > 0 ? (
                <span className="flex flex-col gap-0.5">
                  {(source.webhook.urls ?? []).map((u) => (
                    <span key={u} className="font-mono text-[12.5px] break-all">
                      {u}
                    </span>
                  ))}
                </span>
              ) : (
                <span className="text-muted">On, but no host has a deploy endpoint yet</span>
              )
            ) : (
              <span className="text-muted">Off</span>
            )}
          </Row>
        </dl>

        {newKey && (
          <div className="space-y-2 rounded-lg border border-accent/30 bg-accent-soft/50 px-3.5 py-3">
            <p className="text-sm font-medium">New deploy key</p>
            <CodeBlock text={newKey} copy />
            <p className="text-[13px] text-muted">
              Replace the old key at {providerName[provider]}; builds fail until you do. {deployKeySteps(provider)[0]}
            </p>
            <Button size="sm" variant="secondary" onClick={() => setNewKey(null)}>
              Close
            </Button>
          </div>
        )}
        {newSecret && (
          <div className="space-y-2">
            <SecretOnce label="New webhook secret" secret={newSecret} onDone={() => setNewSecret(null)} />
            <p className="text-[13px] text-muted">Replace the secret in the webhook settings at {providerName[provider]}. Deliveries with the old secret are rejected.</p>
          </div>
        )}
        {source.webhook.enabled && <WebhookHelp source={source} />}
        {source.webhook.enabled && can("write") && <OwnWebhookSecret source={source} />}

        {can("write") && (
          <div className="flex flex-wrap gap-2">
            {source.auth.kind === "ssh_key" && (
              <ConfirmDialog
                trigger={
                  <Button variant="secondary" size="sm">
                    <KeyRound aria-hidden />
                    Rotate key
                  </Button>
                }
                title="Rotate the deploy key?"
                description="npme creates a new key. Builds fail until you add it to the repository."
                confirmLabel="Rotate key"
                pending={rotateKey.isPending}
                problem={rotateKey.error ? toProblem(rotateKey.error) : null}
                onOpenChange={(o) => !o && rotateKey.reset()}
                onConfirm={async () => {
                  const r = await rotateKey.mutateAsync(source.id);
                  setNewKey(r.public_key);
                }}
              />
            )}
            {source.webhook.enabled && (
              <ConfirmDialog
                trigger={
                  <Button variant="secondary" size="sm">
                    <RefreshCw aria-hidden />
                    Rotate webhook secret
                  </Button>
                }
                title="Rotate the webhook secret?"
                description="The old secret stops working at once. You have to paste the new one at your git provider."
                confirmLabel="Rotate secret"
                pending={rotateHook.isPending}
                problem={rotateHook.error ? toProblem(rotateHook.error) : null}
                onOpenChange={(o) => !o && rotateHook.reset()}
                onConfirm={async () => {
                  const r = await rotateHook.mutateAsync(source.id);
                  setNewSecret(r.secret);
                }}
              />
            )}
            <Button
              variant="secondary"
              size="sm"
              pending={clear.isPending}
              onClick={() => clear.mutate(source.id, { onSuccess: () => toast({ title: "Build cache cleared" }), onError: fail("Could not clear the cache") })}
            >
              <Eraser aria-hidden />
              Clear cache
            </Button>
            <ConfirmDialog
              trigger={
                <Button variant="secondary" size="sm" className="text-danger">
                  <Unplug aria-hidden />
                  Disconnect
                </Button>
              }
              title="Disconnect the repository?"
              description="Builds and previews stop. The live version stays online. The deploy key and webhook secret are deleted; remove them at your git provider too."
              confirmLabel="Disconnect"
              destructive
              pending={del.isPending}
              problem={del.error ? toProblem(del.error) : null}
              onOpenChange={(o) => !o && del.reset()}
              onConfirm={async () => {
                await del.mutateAsync(source.id);
                toast({ title: "Repository disconnected" });
                onDisconnected();
              }}
            />
          </div>
        )}
      </CardContent>
    </Card>
  );
}

function WebhookHelp({ source }: { source: GitSource }) {
  const [open, setOpen] = useState(false);
  return (
    <div>
      <Button variant="ghost" size="sm" onClick={() => setOpen(!open)} aria-expanded={open}>
        {open ? "Hide webhook setup steps" : "How to add the webhook"}
      </Button>
      {open && (
        <div className="mt-2">
          <WebhookCard repoUrl={source.repo_url} urls={source.webhook.urls ?? []} />
        </div>
      )}
    </div>
  );
}

/** Stores a webhook secret the git provider made (GitLab signing tokens, whsec_…) in place of npme's own. */
function OwnWebhookSecret({ source }: { source: GitSource }) {
  const inst = useInstance();
  const [open, setOpen] = useState(false);
  const [value, setValue] = useState("");
  const [pending, setPending] = useState(false);
  const [problem, setProblem] = useState<Problem | null>(null);
  const close = () => {
    setOpen(false);
    setValue("");
    setProblem(null);
  };
  const save = async () => {
    setPending(true);
    setProblem(null);
    try {
      await updateGitSource(source.id, updateBody(source, toValues(source), { webhook_secret: value.trim() }), inst);
      toast({ title: "Webhook secret saved" });
      close();
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setPending(false);
    }
  };
  if (!open) {
    return (
      <Button variant="ghost" size="sm" onClick={() => setOpen(true)}>
        Use a secret from your git provider
      </Button>
    );
  }
  return (
    <div className="space-y-2 rounded-lg border border-line px-3.5 py-3">
      <p className="text-sm font-medium">Use a secret from your git provider</p>
      <p className="text-[13px] text-muted">For example the signing token GitLab generates (whsec_…). It replaces the current secret. 16 to 200 characters.</p>
      <Input mono type="password" autoComplete="off" spellCheck={false} aria-label="Webhook secret" value={value} onChange={(e) => setValue(e.target.value)} />
      <ProblemAlert problem={problem} />
      <div className="flex flex-wrap gap-2">
        <Button size="sm" pending={pending} disabled={value.trim().length < 16} onClick={save}>
          Save secret
        </Button>
        <Button size="sm" variant="secondary" onClick={close}>
          Cancel
        </Button>
      </div>
    </div>
  );
}

/** Edit form of a stored source (branch, build plan, triggers, previews). Keyed on the source id by the caller. */
export function SourceEditForm({ source, kind, onClose }: { source: GitSource; kind: TargetKind; onClose: () => void }) {
  const inst = useInstance();
  const [plan, setPlan] = useState<Plan | null>(null);
  const detect = useDetectSource();
  const form = useForm<SettingsValues>({ defaultValues: toValues(source) });
  const [problem, setProblem] = useState<Problem | null>(null);
  const [pending, setPending] = useState(false);
  const [secret, setSecret] = useState<{ secret: string; urls: string[]; path: string } | null>(null);
  const guard = useStaleGuard(form, source.updated_at, () => toValues(source, plan), pending);
  const branch = useWatch({ control: form.control, name: "branch" });

  useEffect(() => {
    detect.mutate({ id: source.id, branch }, { onSuccess: (d) => setPlan(d.plan), onError: () => setPlan(null) });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [source.id, branch]);

  const save = form.handleSubmit(async (v) => {
    setProblem(null);
    setPending(true);
    try {
      const r = await updateGitSource(source.id, updateBody(source, v), inst);
      form.reset(toValues(r.source, plan));
      toast({ title: "Settings saved" });
      if (r.webhook?.secret) setSecret({ secret: r.webhook.secret, urls: r.webhook.urls ?? [], path: r.webhook.url_path });
      else onClose();
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setPending(false);
    }
  });

  if (secret) {
    return (
      <Card>
        <CardHeader title="Webhook turned on" />
        <CardContent className="space-y-4">
          <WebhookCard repoUrl={source.repo_url} urls={secret.urls} secret={secret.secret} urlPath={secret.path} />
          <div className="flex justify-end">
            <Button onClick={onClose}>Done</Button>
          </div>
        </CardContent>
      </Card>
    );
  }
  return (
    <Card>
      <CardHeader title="Edit repository settings" description={source.repo_url} />
      <CardContent>
        <form noValidate onSubmit={save} className="space-y-6">
          {guard.stale && <StaleNote what="source" onReload={guard.reload} />}
          <section className="space-y-3">
            <h3 className="text-sm font-semibold">Build</h3>
            <BuildSection form={form} kind={kind} plan={plan} branches={[]} />
          </section>
          <section className="space-y-3">
            <h3 className="text-sm font-semibold">Triggers</h3>
            <TriggersSection form={form} />
          </section>
          <section className="space-y-3">
            <h3 className="text-sm font-semibold">Previews</h3>
            <PreviewsSection form={form} kind={kind} />
          </section>
          <ProblemAlert problem={problem} />
          <div className="flex justify-end gap-2">
            <Button type="button" variant="secondary" onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" pending={pending}>
              Save settings
            </Button>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}
