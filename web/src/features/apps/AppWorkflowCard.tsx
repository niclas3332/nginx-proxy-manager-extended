import { KeyRound } from "lucide-react";
import { useEffect, useId, useMemo, useState } from "react";
import { Link } from "react-router";
import { CodeBlock } from "../../components/CodeBlock";
import { CopyButton } from "../../components/CopyButton";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { Select } from "../../components/ui/select";
import { Skeleton } from "../../components/ui/skeleton";
import { toast } from "../../components/ui/toast";
import { fieldErrors, toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { useInstance, useListPath } from "../fleet/instance";
import { useHosts } from "../hosts/api";
import { createToken, type CreatedToken } from "../tokens/api";
import { TokenCreatedDialog } from "../tokens/TokenCreatedDialog";
import { useAppWorkflow, type App, type AppWorkflowParams } from "./api";

/** Kinds that can carry the public deploy endpoint. */
const endpointKinds = new Set(["proxy", "site", "app", "dead"]);

const placedKeys = ["branch", "app_dir", "host_id"];

/** value, but only after it stayed the same for ms (the workflow is fetched per input change). */
function useDebounced<T>(value: T, ms: number): T {
  const [shown, setShown] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setShown(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return shown;
}

/** "Create deploy token": a token of the preset "Deploy one app" for this app, shown once. */
function DeployTokenButton({ app }: { app: App }) {
  const inst = useInstance();
  const [pending, setPending] = useState(false);
  const [created, setCreated] = useState<CreatedToken | null>(null);
  const create = async () => {
    setPending(true);
    try {
      setCreated(
        await createToken({
          name: `deploy ${app.name}`,
          preset: "deploy-app",
          preset_resource_id: app.id,
          expires_at: new Date(Date.now() + 365 * 24 * 3600 * 1000).toISOString(),
        }, inst),
      );
    } catch (e) {
      const p = toProblem(e);
      toast({ tone: "danger", title: p.detail ?? "Could not create the token", description: p.hint });
    } finally {
      setPending(false);
    }
  };
  return (
    <>
      <Button variant="secondary" size="sm" onClick={create} pending={pending}>
        <KeyRound aria-hidden />
        Create deploy token
      </Button>
      <TokenCreatedDialog token={created} deploy onClose={() => setCreated(null)} />
    </>
  );
}

/** "Deploy with GitHub Actions": host, branch and app folder of the workflow, and the generated YAML. */
export function AppWorkflowCard({ app }: { app: App }) {
  const id = useId();
  const can = useCan();
  const [inputs, setInputs] = useState({ branch: "", appDir: "", hostId: "" });
  const set = (k: keyof typeof inputs, v: string) => setInputs((cur) => ({ ...cur, [k]: v }));
  const hosts = useHosts();
  const listPath = useListPath();
  const endpointHosts = useMemo(
    () => (hosts.data ?? []).filter((h) => h.enabled && h.deploy_endpoint && h.certificate_id && endpointKinds.has(h.kind)).sort((a, b) => a.name.localeCompare(b.name)),
    [hosts.data],
  );
  const hostId = endpointHosts.some((h) => h.id === inputs.hostId) ? inputs.hostId : (endpointHosts[0]?.id ?? "");

  const params: AppWorkflowParams = useMemo(() => ({ branch: inputs.branch.trim(), app_dir: inputs.appDir.trim(), host_id: hostId }), [inputs, hostId]);
  const debounced = useDebounced(params, 400);
  const wf = useAppWorkflow(app.id, debounced, !!debounced.host_id);
  const problem = wf.isError ? toProblem(wf.error) : null;
  const errs = problem ? fieldErrors(problem) : {};
  const unplaced = problem && (Object.keys(errs).length === 0 || Object.keys(errs).some((k) => !placedKeys.includes(k))) ? problem : null;
  const secrets = wf.data?.secrets ?? [];

  return (
    <Card>
      <CardHeader
        title="Deploy with GitHub Actions"
        description="A workflow in your repository uploads the app on every push to the branch. npme installs the dependencies, builds and starts the new version."
      />
      <CardContent className="space-y-5">
        <p className="text-[13px] text-muted">
          The workflow uploads to https://&lt;domain&gt;/api/deploy of a host with Deploy endpoint. Only this path is public; the admin UI stays internal.
        </p>
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          <FormField
            label="Deploy host"
            error={errs.host_id}
            className="sm:col-span-2 lg:col-span-3"
            help={
              hosts.isError ? (
                "The host list could not be loaded. Choosing a deploy host needs the hosts:read permission."
              ) : endpointHosts.length === 0 && !hosts.isPending ? (
                <>
                  No host accepts deploys yet. Turn on Deploy endpoint on a host with a certificate.{" "}
                  <Link to={listPath("/hosts")} className="text-accent hover:underline">
                    Open hosts
                  </Link>
                </>
              ) : (
                "The workflow sends the app to this host. It needs Deploy endpoint and a certificate."
              )
            }
          >
            <Select
              value={hostId}
              onValueChange={(v) => set("hostId", v)}
              options={endpointHosts.map((h) => ({ value: h.id, label: h.domains?.[0] ? `${h.name} (${h.domains[0]})` : h.name }))}
              placeholder={hosts.isPending ? "Loading hosts…" : "No host with Deploy endpoint"}
              disabled={endpointHosts.length === 0}
            />
          </FormField>
          <FormField label="Branch" error={errs.branch}>
            <Input mono placeholder="main" value={inputs.branch} onChange={(e) => set("branch", e.target.value)} spellCheck={false} />
          </FormField>
          <FormField label="Folder in the repository" error={errs.app_dir} help="The folder with package.json or composer.json. Default: the whole repository." className="sm:col-span-1 lg:col-span-2">
            <Input mono placeholder="." value={inputs.appDir} onChange={(e) => set("appDir", e.target.value)} spellCheck={false} />
          </FormField>
        </div>
        <section aria-labelledby={`${id}-wf`} className="space-y-3 border-t border-line pt-4">
          <h3 id={`${id}-wf`} className="text-sm font-semibold">
            Workflow
          </h3>
          {!debounced.host_id ? (
            <p className="text-[13px] text-muted">Choose a deploy host to get the workflow.</p>
          ) : wf.isError ? (
            <ProblemAlert
              problem={unplaced ?? { status: 422, code: "invalid_input", detail: "Fix the fields marked in red." }}
              fields={Object.keys(errs).filter((k) => placedKeys.includes(k))}
            />
          ) : wf.data ? (
            // While new inputs load, the last workflow stays visible but dimmed.
            <div className={wf.isPlaceholderData ? "space-y-4 opacity-60" : "space-y-4"} aria-busy={wf.isPlaceholderData}>
              <ol className="list-decimal space-y-1 pl-5 text-sm">
                {(wf.data.steps ?? []).map((s, i) => (
                  <li key={i}>{s}</li>
                ))}
              </ol>
              {secrets.length > 0 && (
                <div className="space-y-2 rounded-lg border border-line bg-raised/40 px-3.5 py-3">
                  <p className="text-sm font-medium">Repository secrets</p>
                  <ul className="space-y-1.5 text-[13px]">
                    {secrets.map((s) => (
                      <li key={s.name}>
                        <span className="font-mono font-medium">{s.name}</span>
                        <span className="text-muted">: {s.description}</span>
                      </li>
                    ))}
                  </ul>
                  {can("tokens:write", "*") && (
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-2 pt-1">
                      <DeployTokenButton app={app} />
                      <span className="text-[13px] text-muted">
                        The token is shown once. Add it to the repository as secret <span className="font-mono text-ink">NPME_DEPLOY_TOKEN</span> (Settings → Secrets and
                        variables → Actions).
                      </span>
                    </div>
                  )}
                </div>
              )}
              <div className="space-y-1.5">
                <p className="flex flex-wrap items-center gap-1 text-sm">
                  Save as <span className="font-mono text-[13px] break-all">{wf.data.filename}</span>
                  <CopyButton value={wf.data.filename} label="Copy file name" className="size-7" />
                </p>
                <CodeBlock text={wf.data.yaml} copy />
              </div>
            </div>
          ) : (
            <Skeleton className="h-48" />
          )}
        </section>
      </CardContent>
    </Card>
  );
}
