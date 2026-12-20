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
import { Tabs, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { toast } from "../../components/ui/toast";
import { fieldErrors, toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { useInstance, useListPath } from "../fleet/instance";
import { useHosts } from "../hosts/api";
import { createToken, type CreatedToken } from "../tokens/api";
import { TokenCreatedDialog } from "../tokens/TokenCreatedDialog";
import { useSiteWorkflow, type Site, type SiteWorkflow, type WorkflowParams } from "./api";
import { ReleaseSourceCard } from "./ReleaseSourceCard";

type Variant = "push" | "pull";
type Inputs = { branch: string; packageManager: "npm" | "pnpm" | "none"; nodeVersion: string; buildCommand: string; outputDir: string; hostId: string };

const packageManagers = [
  { value: "npm", label: "npm" },
  { value: "pnpm", label: "pnpm" },
  { value: "none", label: "None (the repository holds the built files)" },
];

/** Kinds that can carry the public deploy endpoint. */
const endpointKinds = new Set(["proxy", "site", "dead"]);

/** value, but only after it stayed the same for ms (the workflow is fetched per input change). */
function useDebounced<T>(value: T, ms: number): T {
  const [shown, setShown] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setShown(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return shown;
}

/** "Create deploy token": a token of the preset "Deploy one site" for this site, shown once. */
function DeployTokenButton({ site }: { site: Site }) {
  const inst = useInstance();
  const [pending, setPending] = useState(false);
  const [created, setCreated] = useState<CreatedToken | null>(null);
  const create = async () => {
    setPending(true);
    try {
      setCreated(await createToken({
          name: `deploy ${site.name}`,
          preset: "deploy-site",
          preset_resource_id: site.id,
          expires_at: new Date(Date.now() + 365 * 24 * 3600 * 1000).toISOString(),
        }, inst));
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

function WorkflowOutput({ wf, site, variant }: { wf: SiteWorkflow; site: Site; variant: Variant }) {
  const can = useCan();
  const steps = wf.steps ?? [];
  const secrets = wf.secrets ?? [];
  return (
    <div className="space-y-4">
      {steps.length > 0 && (
        <ol className="list-decimal space-y-1 pl-5 text-sm">
          {steps.map((s, i) => (
            <li key={i}>{s}</li>
          ))}
        </ol>
      )}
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
          {variant === "push" && can("tokens:write", "*") && (
            <div className="flex flex-wrap items-center gap-x-3 gap-y-2 pt-1">
              <DeployTokenButton site={site} />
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
          Save as <span className="font-mono text-[13px] break-all">{wf.filename}</span>
          <CopyButton value={wf.filename} label="Copy file name" className="size-7" />
        </p>
        <CodeBlock text={wf.yaml} copy />
      </div>
    </div>
  );
}

/** "GitHub Actions": inputs of the workflow, the generated YAML, and for pull the release source. */
export function WorkflowCard({ site }: { site: Site }) {
  const id = useId();
  const [variant, setVariant] = useState<Variant>("push");
  const [inputs, setInputs] = useState<Inputs>({ branch: "", packageManager: "npm", nodeVersion: "", buildCommand: "", outputDir: "", hostId: "" });
  const set = <K extends keyof Inputs>(k: K, v: Inputs[K]) => setInputs((cur) => ({ ...cur, [k]: v }));
  const hosts = useHosts();
  const listPath = useListPath();
  const endpointHosts = useMemo(
    () => (hosts.data ?? []).filter((h) => h.enabled && h.deploy_endpoint && h.certificate_id && endpointKinds.has(h.kind)).sort((a, b) => a.name.localeCompare(b.name)),
    [hosts.data],
  );
  const hostId = endpointHosts.some((h) => h.id === inputs.hostId) ? inputs.hostId : (endpointHosts[0]?.id ?? "");

  const params: WorkflowParams = useMemo(
    () => ({
      variant,
      branch: inputs.branch.trim(),
      package_manager: inputs.packageManager,
      node_version: inputs.nodeVersion.trim(),
      build_command: inputs.buildCommand.trim(),
      output_dir: inputs.outputDir.trim(),
      host_id: variant === "push" ? hostId : undefined,
    }),
    [variant, inputs, hostId],
  );
  const debounced = useDebounced(params, 400);
  const ready = debounced.variant === "pull" || !!debounced.host_id;
  const wf = useSiteWorkflow(site.id, debounced, ready);
  const problem = wf.isError ? toProblem(wf.error) : null;
  const errs = problem ? fieldErrors(problem) : {};
  const placedKeys = ["branch", "package_manager", "node_version", "build_command", "output_dir", "host_id"];
  // A problem goes to the alert when no input shows it (for example asset_name of the release source).
  const unplaced = problem && (Object.keys(errs).length === 0 || Object.keys(errs).some((k) => !placedKeys.includes(k))) ? problem : null;
  const bcPlaceholder = inputs.packageManager === "pnpm" ? "pnpm run build" : inputs.packageManager === "none" ? "No build step" : "npm run build";

  return (
    <Card>
      <CardHeader
        title="GitHub Actions"
        description="A workflow in your repository builds the site on every push to the branch and deploys it."
        actions={
          <Tabs value={variant} onValueChange={(v) => setVariant(v as Variant)}>
            <TabsList aria-label="Workflow variant">
              <TabsTrigger value="push">Push</TabsTrigger>
              <TabsTrigger value="pull">Pull</TabsTrigger>
            </TabsList>
          </Tabs>
        }
      />
      <CardContent className="space-y-5">
        <p className="text-[13px] text-muted">
          {variant === "push"
            ? "Push: the workflow uploads the build to https://<domain>/api/deploy of a host with Deploy endpoint. Only this path is public; the admin UI stays internal."
            : "Pull: the workflow publishes a GitHub release with the build as .zip, and npme fetches it. npme does not need to be reachable from the internet."}
        </p>
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {variant === "push" && (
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
                  "The workflow sends the build to this host. It needs Deploy endpoint and a certificate."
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
          )}
          <FormField label="Branch" error={errs.branch}>
            <Input mono placeholder="main" value={inputs.branch} onChange={(e) => set("branch", e.target.value)} spellCheck={false} />
          </FormField>
          <FormField label="Package manager" error={errs.package_manager}>
            <Select value={inputs.packageManager} onValueChange={(v) => set("packageManager", v as Inputs["packageManager"])} options={packageManagers} />
          </FormField>
          <FormField label="Node.js version" error={errs.node_version}>
            <Input
              mono
              placeholder="24"
              value={inputs.nodeVersion}
              onChange={(e) => set("nodeVersion", e.target.value)}
              disabled={inputs.packageManager === "none"}
              spellCheck={false}
            />
          </FormField>
          <FormField label="Build command" error={errs.build_command} className="sm:col-span-2 lg:col-span-2">
            <Input
              mono
              placeholder={bcPlaceholder}
              value={inputs.buildCommand}
              onChange={(e) => set("buildCommand", e.target.value)}
              disabled={inputs.packageManager === "none"}
              spellCheck={false}
            />
          </FormField>
          <FormField label="Output folder" error={errs.output_dir}>
            <Input mono placeholder="dist" value={inputs.outputDir} onChange={(e) => set("outputDir", e.target.value)} spellCheck={false} />
          </FormField>
        </div>
        <section aria-labelledby={`${id}-wf`} className="space-y-3 border-t border-line pt-4">
          <h3 id={`${id}-wf`} className="text-sm font-semibold">
            Workflow
          </h3>
          {!ready ? (
            <p className="text-[13px] text-muted">Choose a deploy host to get the workflow.</p>
          ) : wf.isError ? (
            // Not listed again: errors shown at the inputs, and the field the detail already names ("asset_name: …").
            <ProblemAlert
              problem={unplaced ?? { status: 422, code: "invalid_input", detail: "Fix the fields marked in red." }}
              fields={Object.keys(errs).filter((k) => placedKeys.includes(k) || problem?.detail?.startsWith(`${k}:`))}
            />
          ) : wf.data ? (
            // While new inputs load, the last workflow stays visible but dimmed.
            <div className={wf.isPlaceholderData ? "opacity-60" : undefined} aria-busy={wf.isPlaceholderData}>
              <WorkflowOutput wf={wf.data} site={site} variant={debounced.variant} />
            </div>
          ) : (
            <Skeleton className="h-48" />
          )}
        </section>
        {variant === "pull" && <ReleaseSourceCard site={site} />}
      </CardContent>
    </Card>
  );
}
