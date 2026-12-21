import { useId, useState, type ReactNode } from "react";
import type { Problem } from "../../api/client";
import { FormField } from "../../components/FormField";
import { PageHeader } from "../../components/PageHeader";
import { Skeleton } from "../../components/ui/skeleton";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Checkbox } from "../../components/ui/checkbox";
import { Select } from "../../components/ui/select";
import { Textarea } from "../../components/ui/textarea";
import { toast } from "../../components/ui/toast";
import { formatBytes } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { savedButNotLoaded } from "../../lib/useDryRunSave";
import { useCan } from "../auth/useMe";
import { InstanceProvider, useInstance, type InstanceRef } from "../fleet/instance";
import { selectionRef, useFleetInstances, useSelection } from "../fleet/lists";
import { RunsOnField } from "../fleet/RunsOn";
import { useHosts } from "../hosts/api";
import { downloadYaml, exportConfig, importConfig, maxYamlBytes, type ConfigExport, type ConfigImportResult } from "./api";
import { ImportPlan } from "./ImportPlan";

const exportKinds = new Set(["proxy", "redirect", "dead", "stream"]);

function today(): string {
  const d = new Date();
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}`;
}

function ExportCard({ picker }: { picker: ReactNode }) {
  const can = useCan();
  const inst = useInstance();
  const hosts = useHosts();
  const scopeId = useId();
  const secretsId = useId();
  const [scope, setScope] = useState<"all" | "host">("all");
  const [hostId, setHostId] = useState("");
  const [secrets, setSecrets] = useState(false);
  const [pending, setPending] = useState(false);
  const [problem, setProblem] = useState<Problem | null>(null);
  const [done, setDone] = useState<ConfigExport | null>(null);
  const exportable = (hosts.data ?? []).filter((h) => exportKinds.has(h.kind));
  const canSecrets = can("config:export-secrets", "*");

  const run = async () => {
    setPending(true);
    setProblem(null);
    setDone(null);
    try {
      const out = await exportConfig({ hostId: scope === "host" ? hostId : undefined, secrets: canSecrets && secrets }, inst);
      downloadYaml(out.yaml, `npme-config-${today()}.yaml`);
      setDone(out);
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setPending(false);
    }
  };

  return (
    <Card>
      <CardHeader
        title="Export"
        description="Hosts of the kinds proxy, redirect, 404 and stream with the networks, proxy profiles, access lists, DNS credentials and certificates they use, plus sites, apps, git sources, notifications, uptime monitors, status pages and settings, as one YAML file. Secrets of sites, apps, git sources, notification channels and settings are never exported; the admin port access is never part of the file."
      />
      <CardContent className="space-y-4">
        {picker}
        <FormField label="What to export">
          <Select
            id={scopeId}
            value={scope}
            onValueChange={(v) => setScope(v as "all" | "host")}
            options={[
              { value: "all", label: "Whole instance" },
              { value: "host", label: "One host" },
            ]}
            className="sm:max-w-64"
          />
        </FormField>
        {scope === "host" && (
          <FormField label="Host">
            <Select
              value={hostId || undefined}
              onValueChange={setHostId}
              options={exportable.map((h) => ({ value: h.id, label: h.name }))}
              placeholder={hosts.isPending ? "Loading…" : "Choose a host"}
              className="sm:max-w-64"
            />
          </FormField>
        )}
        {canSecrets && (
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <Checkbox id={secretsId} checked={secrets} onCheckedChange={(c) => setSecrets(c === true)} />
              <label htmlFor={secretsId} className="text-sm">
                Include secrets
              </label>
            </div>
            {secrets && (
              <p className="rounded-lg border border-warn/40 bg-warn-soft px-3 py-2 text-[13px]">
                The file then contains DNS credentials, private keys, password hashes and snippets in plain text. Secrets of sites, apps, git
                sources, notification channels and settings stay out.
              </p>
            )}
          </div>
        )}
        <ProblemAlert problem={problem} />
        {done && (
          <div role="status" className="space-y-1 text-[13px]">
            <p>
              Downloaded {done.counts.hosts} hosts, {done.counts.certificates} certificates, {done.counts.access_lists} access lists,{" "}
              {done.counts.networks} networks, {done.counts.proxy_profiles} proxy profiles, {done.counts.dns_credentials} DNS credentials,{" "}
              {done.counts.sites} sites, {done.counts.apps} apps, {done.counts.git_sources} git sources, {done.counts.notification_channels}{" "}
              notification channels, {done.counts.notification_rules} notification rules, {done.counts.uptime_monitors} uptime monitors,{" "}
              {done.counts.status_pages} status pages and {done.counts.settings} settings.
            </p>
            {(done.skipped ?? []).length > 0 && (
              <>
                <p className="font-medium">Not in the file:</p>
                <ul className="list-disc space-y-0.5 pl-5 text-muted">
                  {(done.skipped ?? []).map((l, i) => (
                    <li key={i} className="break-words">
                      {l}
                    </li>
                  ))}
                </ul>
              </>
            )}
          </div>
        )}
        <Button onClick={run} pending={pending} disabled={scope === "host" && !hostId}>
          Download YAML
        </Button>
      </CardContent>
    </Card>
  );
}

function ImportCard({ picker }: { picker: ReactNode }) {
  const inst = useInstance();
  const fileId = useId();
  const [text, setText] = useState("");
  const [plan, setPlan] = useState<ConfigImportResult | null>(null);
  const [checked, setChecked] = useState("");
  const [problem, setProblem] = useState<Problem | null>(null);
  const [pending, setPending] = useState<"check" | "apply" | null>(null);

  const size = new Blob([text]).size;
  const tooBig = size > maxYamlBytes;
  // The plan is valid only for the text it was made from.
  const fresh = plan !== null && checked === text;
  const blocked = (plan?.counts.blocked ?? 0) > 0 || !!plan?.nginx_output;
  const changes = (plan?.counts.new ?? 0) + (plan?.counts.update ?? 0);

  const load = async (f: File | undefined) => {
    setProblem(null);
    setPlan(null);
    if (!f) return;
    if (f.size > maxYamlBytes) {
      setProblem({ status: 413, code: "body_too_large", detail: "The file is larger than 4 MiB.", hint: "Export one host at a time." });
      return;
    }
    setText(await f.text());
  };

  const check = async () => {
    setPending("check");
    setProblem(null);
    try {
      setPlan(await importConfig(text, true, inst));
      setChecked(text);
    } catch (e) {
      setPlan(null);
      setProblem(toProblem(e));
    } finally {
      setPending(null);
    }
  };

  const apply = async () => {
    setPending("apply");
    setProblem(null);
    try {
      const r = await importConfig(text, false, inst);
      toast({ title: "Import finished", description: `${r.counts.new} created, ${r.counts.update} updated, ${r.counts.unchanged} unchanged.` });
      setPlan(null);
      setText("");
    } catch (e) {
      if (savedButNotLoaded(e, "import")) {
        setPlan(null);
        setText("");
      } else if (toProblem(e).code === "config_import_partial") {
        // part of the document is saved: the plan is stale, the file stays for a fixed second run
        setPlan(null);
        setProblem(toProblem(e));
      } else {
        setProblem(toProblem(e));
      }
    } finally {
      setPending(null);
    }
  };

  return (
    <Card>
      <CardHeader
        title="Import"
        description="Checks a YAML file from the export first and shows what would be created or changed. Nothing is saved until you apply it."
      />
      <CardContent className="space-y-4">
        {picker}
        <div>
          <label htmlFor={fileId} className="mb-1.5 block text-sm font-medium">
            YAML file
          </label>
          <input
            id={fileId}
            type="file"
            accept=".yaml,.yml,text/yaml,application/yaml"
            disabled={pending !== null}
            onChange={(e) => void load(e.target.files?.[0])}
            className="block w-full text-sm text-muted file:mr-3 file:h-9 file:rounded-md file:border file:border-line file:bg-surface file:px-3.5 file:text-sm file:font-medium file:text-ink hover:file:bg-raised disabled:opacity-60"
          />
        </div>
        <FormField label="Or paste the YAML" help={text ? `${formatBytes(size)} of at most 4 MiB.` : "At most 4 MiB."} error={tooBig ? "The document is larger than 4 MiB." : undefined}>
          <Textarea mono rows={8} value={text} onChange={(e) => setText(e.target.value)} spellCheck={false} disabled={pending !== null} />
        </FormField>
        <ProblemAlert problem={problem} />
        {fresh && plan && <ImportPlan plan={plan} />}
        {fresh && blocked && <p className="text-[13px] text-danger">Fix the blocked items in the file, then check again.</p>}
        <div className="flex flex-wrap gap-2">
          <Button variant="secondary" onClick={check} pending={pending === "check"} disabled={!text.trim() || tooBig || pending !== null}>
            Check
          </Button>
          <Button onClick={apply} pending={pending === "apply"} disabled={!fresh || blocked || changes === 0 || pending !== null}>
            Apply
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}

/** /config: YAML export of the instance (or one host) and a checked import of such a file. */
export function ConfigPage() {
  const sel = useSelection();
  // A picked instance is not validated until the instance list is loaded: show no forms or actions before that.
  if (sel.pending && sel.value !== "all") {
    return (
      <>
        <PageHeader title="Export and import" />
        <Skeleton className="h-40 w-full" />
      </>
    );
  }
  return <ConfigContent key={sel.value} />;
}

function ConfigContent() {
  const sel = useSelection();
  const fleet = useFleetInstances();
  const ref = selectionRef(sel.value) ?? null;
  // Under All on a controller each card asks for its instance (RunsOnField renders only then).
  const all = fleet.isController && sel.value === "all";
  const [from, setFrom] = useState<InstanceRef>(null);
  const [into, setInto] = useState<InstanceRef>(null);
  const exportRef = all ? from : ref;
  const importRef = all ? into : ref;
  return (
    <>
      <PageHeader
        title="Export and import"
        description="Move hosts with their certificates, access lists, networks and profiles, plus sites, apps, git sources, notifications, uptime and settings between instances, or keep them in version control."
      />
      <div className="space-y-6">
        <InstanceProvider value={exportRef}>
          {/* A new instance gets a fresh card: its hosts and rights differ. */}
          <ExportCard
            key={exportRef ?? "local"}
            picker={
              <RunsOnField
                value={from}
                onChange={setFrom}
                label="Export from"
                help="The instance whose configuration goes into the file. Instances that are offline or run another npme version are not listed."
              />
            }
          />
        </InstanceProvider>
        <InstanceProvider value={importRef}>
          <ImportCard
            key={importRef ?? "local"}
            picker={
              <RunsOnField
                value={into}
                onChange={setInto}
                label="Import into"
                help="The instance that gets the objects of the file. Instances that are offline or run another npme version are not listed."
              />
            }
          />
        </InstanceProvider>
      </div>
    </>
  );
}
