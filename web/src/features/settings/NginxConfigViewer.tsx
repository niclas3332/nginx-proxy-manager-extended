import { useQuery } from "@tanstack/react-query";
import { FileCode2 } from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";
import { clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { CodeBlock } from "../../components/CodeBlock";
import { FormField } from "../../components/FormField";
import { QueryState } from "../../components/QueryState";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Select } from "../../components/ui/select";
import { cn } from "../../lib/cn";
import { ikey, InstanceProvider, useInstance, type InstanceRef } from "../fleet/instance";
import { useFleetInstances, useSelection } from "../fleet/lists";
import { useHosts } from "../hosts/api";
import { isNginxNotManaged, NginxNotManaged, nginxRetry } from "./NginxStatusCard";

type ConfigFile = { path: string; label: string; detail: string };

/** nginx.conf first, then the files per host (http/, stream/) named after their host. */
function describeFiles(paths: string[], hostNames: Map<string, string>): ConfigFile[] {
  const describe = (path: string): ConfigFile => {
    if (path === "nginx.conf") return { path, label: "nginx.conf", detail: "Main file: ports, logging, includes" };
    const m = /^(http|stream)\/(.+)\.conf$/.exec(path);
    const name = m && hostNames.get(m[2]);
    if (m && name) return { path, label: `${name} (${m[1] === "http" ? "HTTP" : "stream"})`, detail: path };
    return { path, label: path, detail: "" };
  };
  return paths
    .map(describe)
    .sort((a, b) => (a.path === "nginx.conf" ? -1 : b.path === "nginx.conf" ? 1 : a.label.localeCompare(b.label)));
}

function ConfigFiles({ generation, files }: { generation: string; files: Record<string, string> }) {
  const hosts = useHosts();
  const list = useMemo(() => {
    const names = new Map((hosts.data ?? []).map((h) => [h.id, h.name]));
    return describeFiles(Object.keys(files), names);
  }, [files, hosts.data]);
  const [picked, setPicked] = useState<string>();
  const current = picked && picked in files ? picked : list[0]?.path;

  if (list.length === 0) return <p className="text-sm text-muted">nginx has no config yet.</p>;
  return (
    <div className="space-y-3">
      <p className="text-[13px] text-muted">
        Generation <span className="font-mono text-ink">{generation}</span>, {list.length} {list.length === 1 ? "file" : "files"}. Passwords of
        access lists are never shown.
      </p>
      <div className="grid gap-3 lg:grid-cols-[15rem_minmax(0,1fr)]">
        <FormField label="File" className="lg:hidden">
          <Select value={current} onValueChange={setPicked} options={list.map((f) => ({ value: f.path, label: f.label, description: f.detail }))} />
        </FormField>
        <ul className="hidden space-y-0.5 lg:block" aria-label="Config files">
          {list.map((f) => (
            <li key={f.path}>
              <button
                type="button"
                onClick={() => setPicked(f.path)}
                aria-current={f.path === current || undefined}
                className={cn(
                  "w-full rounded-md px-2.5 py-1.5 text-left hover:bg-raised",
                  f.path === current && "bg-accent-soft/70 text-ink hover:bg-accent-soft",
                )}
              >
                <span className="block truncate text-sm font-medium">{f.label}</span>
                {f.detail && <span className="block truncate text-xs text-muted">{f.detail}</span>}
              </button>
            </li>
          ))}
        </ul>
        {current && (
          <div className="min-w-0">
            <p className="mb-1.5 font-mono text-xs text-muted">{current}</p>
            <CodeBlock text={files[current] ?? ""} copy />
          </div>
        )}
      </div>
    </div>
  );
}

/**
 * The config files nginx runs right now, loaded only when the user asks for them. Callers render it only for users
 * with hosts:snippets: the files contain the raw snippets of all hosts. Under All on a controller it asks which
 * instance's files to show (this instance first).
 */
export function NginxConfigViewer() {
  const inst = useInstance();
  const fleet = useFleetInstances();
  const sel = useSelection();
  const [picked, setPicked] = useState<InstanceRef>(null);
  const all = inst === null && fleet.isController && sel.value === "all";
  if (!all) return <ViewerCard />;
  // Offline instances cannot answer; another version can still be read.
  const options = [
    { value: "local", label: fleet.localName, description: "This instance" },
    ...fleet.instances.filter((i) => i.state === "online" || i.state === "version_mismatch").map((i) => ({ value: i.id, label: i.name })),
  ];
  const picker = (
    <FormField label="Instance" className="sm:max-w-64">
      <Select value={picked ?? "local"} onValueChange={(v) => setPicked(v === "local" ? null : v)} options={options} />
    </FormField>
  );
  return (
    <InstanceProvider value={picked}>
      <ViewerCard picker={picker} />
    </InstanceProvider>
  );
}

function ViewerCard({ picker }: { picker?: ReactNode }) {
  const [open, setOpen] = useState(false);
  const inst = useInstance();
  const config = useQuery({
    queryKey: ikey(inst, qk.nginxConfig),
    queryFn: async () => unwrap(await clientFor(inst).GET("/api/v1/nginx/config")),
    enabled: open,
    retry: nginxRetry,
  });
  return (
    <Card>
      <CardHeader
        title="Active nginx config"
        description="The files npme wrote from your hosts and nginx runs now. Read-only: change a host to change them."
        actions={
          open ? (
            <Button variant="secondary" size="sm" onClick={() => config.refetch()} pending={config.isFetching}>
              Reload
            </Button>
          ) : (
            <Button variant="secondary" size="sm" onClick={() => setOpen(true)}>
              <FileCode2 aria-hidden />
              Show config
            </Button>
          )
        }
      />
      {(open || picker) && (
        <CardContent className="space-y-4">
          {picker}
          {open &&
            (isNginxNotManaged(config.error) ? (
              <NginxNotManaged />
            ) : (
              <QueryState query={config}>{(c) => <ConfigFiles generation={c.generation} files={c.files ?? {}} />}</QueryState>
            ))}
        </CardContent>
      )}
    </Card>
  );
}
