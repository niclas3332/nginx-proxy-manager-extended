import { ArrowLeft, ArrowRight, CircleCheck, CircleX, PlugZap, TriangleAlert } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useForm, useWatch } from "react-hook-form";
import { Link } from "react-router";
import { useInstance, useListPath } from "../fleet/instance";
import type { Problem } from "../../api/client";
import { CodeBlock } from "../../components/CodeBlock";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { RadioCards } from "../../components/ui/radio-cards";
import { toProblem } from "../../lib/problem";
import {
  createGitSource,
  updateGitSource,
  useDeleteGitSource,
  useDetectSource,
  useTestSource,
  useTrustHostKey,
  useTriggerBuild,
  type GitSource,
  type GitTestResult,
  type Plan,
  type TargetKind,
  type WebhookSecret,
} from "./api";
import { HostKeyDialog } from "./HostKeyDialog";
import { deployKeySteps, providerName, providerOf, toValues, tokenSteps, updateBody, type SettingsValues } from "./model";
import { BuildSection, PreviewsSection, TriggersSection } from "./SettingsSections";
import { WebhookCard } from "./WebhookCard";

type AuthKind = "none" | "ssh_key" | "token";

const stepNames = ["Repository", "Access", "Test", "Build", "Triggers", "Previews"];

const isSshUrl = (u: string) => /^ssh:\/\//i.test(u.trim()) || /^[^@/\s:]+@[^:/\s]+:/.test(u.trim());
const isHttpsUrl = (u: string) => /^https?:\/\//i.test(u.trim());
const isPlainHttp = (u: string) => /^http:\/\//i.test(u.trim());

function Steps({ step, skipAccess }: { step: number; skipAccess: boolean }) {
  return (
    <ol className="flex flex-wrap gap-x-4 gap-y-1 text-[13px]" aria-label="Steps">
      {stepNames.map((n, i) =>
        i === 1 && skipAccess ? null : (
          <li key={n} className={i === step ? "font-semibold text-ink" : i < step ? "text-muted" : "text-muted/60"} aria-current={i === step ? "step" : undefined}>
            {i + 1}. {n}
          </li>
        ),
      )}
    </ol>
  );
}

/** Picks the branch to start with: main, master or the first one. */
const pickBranch = (branches: string[], current: string) => (branches.includes(current) || branches.length === 0 ? current : branches.includes("master") ? "master" : branches[0]);

/**
 * Connect a repository to a site or app in six steps. The source is created (disabled) when the repository step is
 * done, so the deploy key exists before the user has to paste it; Finish enables it and starts the first build.
 * resume: a source that was created but never finished continues at the test.
 */
export function ConnectWizard({
  kind,
  target,
  resume,
  onStarted,
  onClose,
}: {
  kind: TargetKind;
  target: { id: string; name: string };
  resume?: GitSource;
  onStarted: () => void;
  onClose: () => void;
}) {
  const inst = useInstance();
  const [source, setSource] = useState<GitSource | null>(resume ?? null);
  const [step, setStep] = useState(resume ? 2 : 0);
  const [url, setUrl] = useState(resume?.repo_url ?? "");
  const [authKind, setAuthKind] = useState<AuthKind>((resume?.auth.kind as AuthKind) ?? "none");
  const [token, setToken] = useState("");
  const [tokenUser, setTokenUser] = useState(resume?.auth.token_username ?? "");
  const [publicKey, setPublicKey] = useState(resume?.public_key ?? "");
  const [branches, setBranches] = useState<string[]>([]);
  const [problem, setProblem] = useState<Problem | null>(null);
  const [busy, setBusy] = useState(false);
  const del = useDeleteGitSource();
  const [finished, setFinished] = useState(false);
  // A resumed source keeps the wizard on screen after Finish (the source is enabled then).
  useEffect(() => {
    if (resume) onStarted();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const provider = providerOf(url);
  const skipAccess = authKind !== "ssh_key";

  const changeUrl = (u: string) => {
    setUrl(u);
    if (isSshUrl(u)) setAuthKind("ssh_key");
    else if (isHttpsUrl(u) && authKind === "ssh_key") setAuthKind("none");
  };

  const urlError = !url.trim() ? "Enter the repository URL." : authKind === "ssh_key" && !isSshUrl(url) ? "A deploy key needs an SSH URL such as git@github.com:owner/repo.git." : authKind !== "ssh_key" && !isHttpsUrl(url) ? "Use an https:// URL, or choose a deploy key for an SSH URL." : null;
  const tokenError = authKind === "token" && !token.trim() && !source?.token_set ? "Enter the access token." : null;

  const saveRepo = async () => {
    setProblem(null);
    setBusy(true);
    try {
      const auth = {
        kind: authKind,
        ...(authKind === "token" ? { token: token.trim() || undefined, token_username: tokenUser.trim() || undefined } : {}),
      };
      if (!source) {
        const r = await createGitSource(
          {
          target_kind: kind,
          target_id: target.id,
          repo_url: url.trim(),
          auth,
          branch: "main",
          enabled: false,
          auto_deploy: true,
          auto_install_runtime: true,
          poll_interval_seconds: 120,
          submodules: true,
          lfs: true,
          },
          inst,
        );
        onStarted();
        setSource(r.source);
        setPublicKey(r.public_key ?? r.source.public_key);
        setToken("");
        setStep(authKind === "ssh_key" ? 1 : 2);
      } else {
        const r = await updateGitSource(source.id, { ...updateBody(source, toValues(source)), repo_url: url.trim(), auth }, inst);
        setSource(r.source);
        setPublicKey(r.source.public_key);
        setToken("");
        setStep(authKind === "ssh_key" ? 1 : 2);
      }
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setBusy(false);
    }
  };

  const cancel = async () => {
    if (source && !finished) {
      try {
        await del.mutateAsync(source.id);
      } catch (e) {
        setProblem(toProblem(e));
        return;
      }
    }
    onClose();
  };

  return (
    <Card>
      <CardHeader
        title="Connect a repository"
        description={`Build ${target.name} from a git repository. For a public repository the URL is enough.`}
        actions={
          <Button variant="ghost" size="sm" onClick={cancel} pending={del.isPending}>
            Cancel
          </Button>
        }
      />
      <CardContent className="space-y-5">
        <Steps step={step} skipAccess={skipAccess} />
        {step === 0 && (
          <div className="space-y-4">
            <FormField label="Repository URL" help="https://github.com/owner/repo, or an SSH URL like git@github.com:owner/repo.git" error={urlError && url ? urlError : undefined} required>
              <Input mono value={url} onChange={(e) => changeUrl(e.target.value)} placeholder="https://github.com/owner/repo" autoComplete="off" spellCheck={false} />
            </FormField>
            <FormField label="Access">
              <RadioCards
                value={authKind}
                onValueChange={(v) => setAuthKind(v as AuthKind)}
                columns={3}
                options={[
                  { value: "none", title: "Public repository", description: "No login needed." },
                  { value: "ssh_key", title: "Deploy key (SSH)", description: "npme creates a read-only key for you." },
                  { value: "token", title: "Access token (https)", description: "A token that can only read." },
                ]}
              />
            </FormField>
            {authKind === "token" && (
              <div className="space-y-3">
                <FormField label="Access token" help="Stored encrypted and never shown again." error={tokenError ?? undefined}>
                  <Input type="password" mono autoComplete="new-password" value={token} onChange={(e) => setToken(e.target.value)} />
                </FormField>
                {isPlainHttp(url) && (
                  <div role="alert" className="flex gap-3 rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-3 text-sm">
                    <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden />
                    <p>This URL uses http:// without encryption: the token is sent in clear text. Use https:// if the server offers it.</p>
                  </div>
                )}
                <FormField label="User name" help="Leave empty for x-access-token (GitHub).">
                  <Input mono value={tokenUser} onChange={(e) => setTokenUser(e.target.value)} placeholder="x-access-token" autoComplete="off" />
                </FormField>
                <div>
                  <p className="mb-1 text-sm font-medium">Create the token at {providerName[provider]}</p>
                  <ol className="list-decimal space-y-0.5 pl-5 text-[13px] text-muted">
                    {tokenSteps(provider).map((s) => (
                      <li key={s}>{s}</li>
                    ))}
                  </ol>
                </div>
              </div>
            )}
            <ProblemAlert problem={problem} />
            <div className="flex justify-end">
              <Button onClick={saveRepo} pending={busy} disabled={!!urlError || !!tokenError}>
                Continue
                <ArrowRight aria-hidden />
              </Button>
            </div>
          </div>
        )}
        {step === 1 && source && (
          <div className="space-y-4">
            <div className="space-y-1.5">
              <p className="text-sm font-medium">Deploy key</p>
              <CodeBlock text={publicKey} copy />
              <p className="text-[13px] break-all text-muted">
                Fingerprint: <span className="font-mono">{source.key_fingerprint}</span>
              </p>
            </div>
            <div>
              <p className="mb-1 text-sm font-medium">Add it at {providerName[provider]} as a read-only deploy key</p>
              <ol className="list-decimal space-y-0.5 pl-5 text-[13px] text-muted">
                {deployKeySteps(provider).map((s) => (
                  <li key={s}>{s}</li>
                ))}
              </ol>
            </div>
            <div className="flex justify-between">
              <Button variant="secondary" onClick={() => setStep(0)}>
                <ArrowLeft aria-hidden />
                Back
              </Button>
              <Button onClick={() => setStep(2)}>
                I added the key
                <ArrowRight aria-hidden />
              </Button>
            </div>
          </div>
        )}
        {step === 2 && source && (
          <TestStep
            source={source}
            onBack={() => setStep(skipAccess ? 0 : 1)}
            onOk={(b) => {
              setBranches(b);
              setStep(3);
            }}
          />
        )}
        {step >= 3 && source && (
          <SettingsSteps
            key={source.id}
            kind={kind}
            source={source}
            branches={branches}
            step={step}
            setStep={setStep}
            onFinished={() => setFinished(true)}
            onClose={onClose}
          />
        )}
      </CardContent>
    </Card>
  );
}

/** Step 3: connects, lists branches; an unknown SSH host key opens the confirmation dialog. */
function TestStep({ source, onBack, onOk }: { source: GitSource; onBack: () => void; onOk: (branches: string[]) => void }) {
  const test = useTestSource();
  const trust = useTrustHostKey();
  const [result, setResult] = useState<GitTestResult | null>(null);
  const [problem, setProblem] = useState<Problem | null>(null);
  const [dialog, setDialog] = useState(false);

  const run = () => {
    setProblem(null);
    test.mutate(source.id, {
      onSuccess: (r) => {
        setResult(r);
        if (!r.ok && r.host_key) setDialog(true);
      },
      onError: (e) => setProblem(toProblem(e)),
    });
  };
  // Runs once when the step opens.
  const started = useRef(false);
  useEffect(() => {
    if (started.current) return;
    started.current = true;
    run();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const fp = result?.host_key?.fingerprint ?? "";
  return (
    <div className="space-y-4">
      {test.isPending && <p className="text-sm text-muted">Connecting to the repository…</p>}
      <ProblemAlert problem={problem} />
      {result?.ok && (
        <div className="space-y-2">
          <p className="flex items-center gap-2 text-sm font-medium">
            <CircleCheck className="size-4 text-ok" aria-hidden />
            Connected
          </p>
          <div className="flex flex-wrap gap-1.5">
            {(result.branches ?? []).map((b) => (
              <Badge key={b}>{b}</Badge>
            ))}
          </div>
        </div>
      )}
      {result && !result.ok && (
        <div role="alert" className="flex gap-3 rounded-lg border border-danger/30 bg-danger-soft px-3.5 py-3 text-sm">
          <CircleX className="mt-0.5 size-4 shrink-0 text-danger" aria-hidden />
          <div className="min-w-0 space-y-1">
            <p className="font-medium break-words">{result.error || "The repository could not be reached."}</p>
            {result.code && <p className="font-mono text-[12px] text-muted">{result.code}</p>}
            {result.code === "git_auth_failed" && source.auth.kind === "ssh_key" && <p className="text-[13px] text-muted">Check that the deploy key is added to the repository.</p>}
          </div>
        </div>
      )}
      <HostKeyDialog
        open={dialog}
        onOpenChange={setDialog}
        repoUrl={source.repo_url}
        fingerprint={fp}
        status={result?.host_key?.status ?? "unknown"}
        pending={trust.isPending}
        problem={trust.error ? toProblem(trust.error) : null}
        onTrust={() =>
          trust.mutate(
            { id: source.id, fingerprint: fp },
            {
              onSuccess: () => {
                setDialog(false);
                run();
              },
            },
          )
        }
      />
      <div className="flex flex-wrap justify-between gap-2">
        <Button variant="secondary" onClick={onBack}>
          <ArrowLeft aria-hidden />
          Back
        </Button>
        <div className="flex gap-2">
          <Button variant="secondary" onClick={run} pending={test.isPending}>
            <PlugZap aria-hidden />
            Test again
          </Button>
          <Button disabled={!result?.ok} onClick={() => onOk(result?.branches ?? [])}>
            Continue
            <ArrowRight aria-hidden />
          </Button>
        </div>
      </div>
    </div>
  );
}

/** Steps 4–6 share one form; Finish saves it, turns the source on and starts the first build. */
function SettingsSteps({
  kind,
  source,
  branches,
  step,
  setStep,
  onFinished,
  onClose,
}: {
  kind: TargetKind;
  source: GitSource;
  branches: string[];
  step: number;
  setStep: (n: number) => void;
  onFinished: () => void;
  onClose: () => void;
}) {
  const inst = useInstance();
  const listPath = useListPath();
  const form = useForm<SettingsValues>({ defaultValues: { ...toValues(source), branch: pickBranch(branches, source.branch) } });
  const detect = useDetectSource();
  const trigger = useTriggerBuild();
  const [plan, setPlan] = useState<Plan | null>(null);
  const [notes, setNotes] = useState<string[]>([]);
  const [problem, setProblem] = useState<Problem | null>(null);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState<{ webhook?: WebhookSecret; urls: string[]; buildError: Problem | null; webhookOn: boolean } | null>(null);
  const branch = useWatch({ control: form.control, name: "branch" });

  // Detection of the chosen branch (on entering and when the branch changes).
  useEffect(() => {
    detect.mutate(
      { id: source.id, branch },
      {
        onSuccess: (d) => {
          setPlan(d.plan);
          setNotes(d.notes ?? []);
        },
        onError: () => setPlan(null),
      },
    );
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [source.id, branch]);

  const finish = form.handleSubmit(async (v) => {
    setProblem(null);
    setBusy(true);
    try {
      const r = await updateGitSource(source.id, updateBody(source, v, { enabled: true }), inst);
      let buildError: Problem | null = null;
      try {
        await trigger.mutateAsync({ id: source.id, branch: v.branch });
      } catch (e) {
        buildError = toProblem(e);
      }
      onFinished();
      setDone({ webhook: r.webhook, urls: r.webhook?.urls ?? r.source.webhook.urls ?? [], buildError, webhookOn: r.source.webhook.enabled });
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setBusy(false);
    }
  });

  if (done) {
    return (
      <div className="space-y-4">
        <p className="flex items-center gap-2 text-sm font-medium">
          <CircleCheck className="size-4 text-ok" aria-hidden />
          Repository connected. The first build has {done.buildError ? "not started" : "been queued"}.
        </p>
        {done.buildError && <ProblemAlert problem={done.buildError} />}
        {done.webhookOn && <WebhookCard repoUrl={source.repo_url} urls={done.urls} secret={done.webhook?.secret} urlPath={done.webhook?.url_path} />}
        <div className="flex flex-wrap justify-end gap-2">
          <Button asChild variant="secondary">
            <Link to={listPath("/builds")}>Show builds</Link>
          </Button>
          <Button onClick={onClose}>Done</Button>
        </div>
      </div>
    );
  }

  return (
    <form noValidate onSubmit={finish} className="space-y-5">
      {step === 3 && (
        <>
          {detect.isPending && <p className="text-sm text-muted">Looking at the repository…</p>}
          <ProblemAlert problem={detect.error ? toProblem(detect.error) : null} />
          <BuildSection form={form} kind={kind} plan={plan} branches={branches} />
          {notes.length > 0 && (
            <ul className="list-disc space-y-0.5 pl-5 text-[13px] text-muted">
              {notes.map((n) => (
                <li key={n}>{n}</li>
              ))}
            </ul>
          )}
        </>
      )}
      {step === 4 && <TriggersSection form={form} />}
      {step === 5 && <PreviewsSection form={form} kind={kind} />}
      <ProblemAlert problem={problem} />
      <div className="flex flex-wrap justify-between gap-2">
        <Button type="button" variant="secondary" onClick={() => setStep(step - 1)}>
          <ArrowLeft aria-hidden />
          Back
        </Button>
        {/* Own keys: React must not reuse the Continue button as the submit button, or the click that opens the
            last step also submits the form (the browser submits after the click when the type became submit). */}
        {step < 5 ? (
          <Button key="next" type="button" onClick={() => setStep(step + 1)}>
            Continue
            <ArrowRight aria-hidden />
          </Button>
        ) : (
          <Button key="finish" type="submit" pending={busy}>
            Finish and build
          </Button>
        )}
      </div>
    </form>
  );
}
