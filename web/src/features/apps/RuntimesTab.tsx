import { ChevronRight, Download, LoaderCircle, Trash2 } from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router";
import type { components } from "../../api/schema";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { SkeletonRows } from "../../components/ui/skeleton";
import { DataTableRows, DataTableToolbar, NoMatch, SortTH, useDataTable } from "../../components/ui/data-table";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { toast } from "../../components/ui/toast";
import { formatDateTime, formatRelative } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider, useInstance, useInstancePath, type InstanceRef } from "../fleet/instance";
import { useReadOnlyInstances } from "../fleet/listUtil";
import { useLiveFleet, type ListInstance, type Tagged } from "../fleet/lists";
import { instanceNames, instancesLabel } from "../fleet/fleetGroup";
import { InstancesCell, useFleetGrouping } from "../fleet/FleetGrouping";
import { groupNotes, instanceSetLabel, instanceSetText } from "../fleet/notes";
import { CopiesMenu } from "../fleet/copies";
import { DropdownMenuItem } from "../../components/ui/dropdown-menu";
import { RunsOnField } from "../fleet/RunsOn";
import { runtimesLiveKey, useDeleteRuntime, useInstallRuntime, useRuntimes, type AvailableRuntime, type Runtime } from "./api";
import { formatBytes, runtimeLabel } from "./model";

type Kind = "node" | "php";

const kinds: { kind: Kind; title: string; source: string }[] = [
  { kind: "node", title: "Node.js", source: "Official builds from nodejs.org, checked against their SHA-256 sums." },
  { kind: "php", title: "PHP", source: "Static PHP builds from npme's catalog (static-php), checked against pinned SHA-256 sums." },
];

const key = (r: { kind: string; version: string }) => `${r.kind}@${r.version}`;

type RuntimeList = components["schemas"]["ListRuntimesOutputBody"];
type Row = Tagged<Runtime>;
type Install = ReturnType<typeof useInstallRuntime>;

function StatusBadge({ r }: { r: Runtime }) {
  switch (r.status) {
    case "installed":
      return (
        <Badge tone="ok" dot>
          Installed
        </Badge>
      );
    case "installing":
      return (
        <Badge tone="accent">
          <LoaderCircle className="size-3 animate-spin" aria-hidden />
          Installing
        </Badge>
      );
    case "failed":
      return (
        <Badge tone="danger" dot>
          Failed
        </Badge>
      );
    case "wrong_arch":
      return (
        <Badge tone="warn" dot title={`Installed for ${r.arch}`}>
          Other architecture
        </Badge>
      );
    default:
      return <Badge>{r.status}</Badge>;
  }
}

/** The apps that use a runtime, as links. */
function UsedBy({ names }: { names: string[] }) {
  const path = useInstancePath();
  if (names.length === 0) return <span className="text-[13px] text-muted">No app</span>;
  return (
    <span className="flex flex-wrap gap-x-2 gap-y-0.5">
      {names.map((n) => (
        <Link key={n} to={path(`/apps/${encodeURIComponent(n)}`)} className="text-[13px] text-accent underline-offset-2 hover:underline">
          {n}
        </Link>
      ))}
    </span>
  );
}

/** Install again and Delete of one row; it reads the rights of the row's instance (inside its InstanceProvider). */
function RowActions({ r, busy, readOnly, onInstall, onDelete }: { r: Row; busy: boolean; readOnly: boolean; onInstall: () => void; onDelete: () => void }) {
  const can = useCan();
  if (readOnly) return null;
  const canWrite = can("apps:write", "app", "*");
  const canDelete = can("apps:delete", "app", "*");
  return (
    <span className="inline-flex flex-col items-end gap-1 sm:flex-row">
      {canWrite && (r.status === "failed" || r.status === "wrong_arch") && (
        <Button variant="secondary" size="sm" disabled={busy} aria-label={`Install ${runtimeLabel(r)} again`} onClick={onInstall}>
          <Download aria-hidden />
          <span className="hidden sm:inline">Install again</span>
        </Button>
      )}
      {canDelete && r.status !== "installing" && (
        <Button variant="ghost" size="icon" className="size-8 text-danger" aria-label={`Delete ${runtimeLabel(r)}`} onClick={onDelete}>
          <Trash2 aria-hidden />
        </Button>
      )}
    </span>
  );
}

/**
 * The installed runtimes. showInstance: rows of every instance with an Instance column; each row works on its own
 * instance (Install again, Delete, the app links). busy(instance) = an install runs there.
 */
function InstalledTable({
  list,
  instances = null,
  showInstance,
  readOnly,
  busy,
  install,
}: {
  list: Row[];
  /** The instances asked (All on a controller): the same version on several shows once with All instances or N of M. */
  instances?: ListInstance[] | null;
  showInstance: boolean;
  readOnly: Set<string>;
  busy: (instance: InstanceRef) => boolean;
  install: Install;
}) {
  const can = useCan();
  const del = useDeleteRuntime();
  const [deleting, setDeleting] = useState<Row | null>(null);
  const used = deleting?.used_by ?? [];
  const again = (r: Row) =>
    install.mutate(
      { kind: r.kind as Kind, version: r.version, instance: r._instance },
      { onSuccess: () => toast({ title: "Installing the runtime", description: `${runtimeLabel(r)} downloads in the background.` }) },
    );
  const g = useFleetGrouping(list, (r) => `${key(r)}|${r.status}`, instances);
  const versionSort = (r: Row) => `${r.kind}@${r.version.split(".").map((p) => p.padStart(6, "0")).join(".")}`;
  const table = useDataTable(g.entries, {
    search: (e) => [runtimeLabel(e.row), e.row.version, e.rows.flatMap((r) => r.used_by ?? []), showInstance ? instanceNames(e) : null],
    filters: [
      { key: "kind", label: "Runtime", value: (e) => e.row.kind, labelOf: (k) => (k === "node" ? "Node.js" : k === "php" ? "PHP" : k), kind: "chips" },
      { key: "status", label: "Status", value: (e) => e.row.status },
      { key: "use", label: "Use", value: (e) => (e.rows.some((r) => (r.used_by?.length ?? 0) > 0) ? "used" : "unused"), options: [{ value: "used", label: "Used by an app" }, { value: "unused", label: "Not used" }] },
      ...(showInstance ? [g.instanceFilter] : []),
    ],
    sorts: {
      runtime: { value: (e) => versionSort(e.row), desc: true },
      instance: (e) => (e.all ? "" : instancesLabel(e, g.total)),
      status: (e) => e.row.status,
      size: { value: (e) => e.row.size_bytes, desc: true },
      used: { value: (e) => e.rows.reduce((n, r) => n + (r.used_by?.length ?? 0), 0), desc: true },
    },
    groups: [{ key: "kind", label: "Group by runtime", value: (e) => (e.row.kind === "node" ? "Node.js" : "PHP") }, ...(showInstance ? [g.instanceGroup] : [])],
  });
  return (
    <>
      {(list.length > 5 || showInstance) && (
        <DataTableToolbar table={table} label="Search runtimes" placeholder="Search version or app" />
      )}
      {table.empty ? <NoMatch table={table} what="runtimes" /> : (
      <Table>
        <THead>
          <tr>
            <SortTH table={table} sortKey="runtime">Runtime</SortTH>
            {showInstance && <SortTH table={table} sortKey="instance">Instance</SortTH>}
            <SortTH table={table} sortKey="status">Status</SortTH>
            <SortTH table={table} sortKey="size" className="hidden sm:table-cell">Size</SortTH>
            <SortTH table={table} sortKey="used" className="hidden sm:table-cell">Used by</SortTH>
            <TH>
              <span className="sr-only">Actions</span>
            </TH>
          </tr>
        </THead>
        <TBody>
          <DataTableRows
            table={table}
            colSpan={5 + (showInstance ? 1 : 0)}
            row={(e) => {
              const r = e.row;
              const multi = e.rows.length > 1;
              // An app name used on several instances is listed once with them ("shop (All instances)").
              const usedBy = multi
                ? groupNotes(e.rows.flatMap((x) => (x.used_by ?? []).map((n) => ({ name: x._instanceName, text: n })))).map(
                    (u) => `${u.text} (${instanceSetLabel(u.names, g.total)})`,
                  )
                : [...new Set(e.rows.flatMap((x) => x.used_by ?? []))];
              return (
            <InstanceProvider key={multi ? `group:${e.key}` : `${r._instance ?? "local"}:${key(r)}`} value={r._instance}>
              <TR>
                <TD>
                  <span className="block font-medium">{runtimeLabel(r)}</span>
                  {r.installed_at && (
                    <span className="text-xs text-muted" title={formatDateTime(r.installed_at)}>
                      {r.status === "installing" ? "started" : "changed"} {formatRelative(r.installed_at)}
                    </span>
                  )}
                </TD>
                {showInstance && (
                  <TD className="max-w-28 sm:max-w-40">
                    <InstancesCell entry={e} total={g.total} />
                  </TD>
                )}
                <TD className="max-w-72">
                  <StatusBadge r={r} />
                  {r.status === "failed" && r.error && <span className="mt-1 block text-xs break-words text-danger">{r.error}</span>}
                  {r.status === "wrong_arch" && <span className="mt-1 block text-xs text-muted">Installed for {r.arch}: install it again for this machine.</span>}
                  {/* Narrow screens have no "Used by" column. */}
                  <span className="mt-1 block sm:hidden">
                    <UsedBy names={usedBy} />
                  </span>
                </TD>
                <TD className="hidden text-[13px] whitespace-nowrap tabular-nums sm:table-cell">{r.size_bytes > 0 ? formatBytes(r.size_bytes) : "–"}</TD>
                <TD className="hidden max-w-48 sm:table-cell">
                  <UsedBy names={usedBy} />
                </TD>
                <TD className="text-right whitespace-nowrap">
                  {multi ? (
                    <CopiesMenu
                      label={runtimeLabel(r)}
                      rows={e.rows.filter((x) => !readOnly.has(x._instance ?? "local"))}
                      perCopy={(x) => (
                        <>
                          {can("apps:write", "app", "*") && (x.status === "failed" || x.status === "wrong_arch") && (
                            <DropdownMenuItem disabled={busy(x._instance)} onSelect={() => again(x)}>
                              <Download aria-hidden />
                              Install again on {x._instanceName}
                            </DropdownMenuItem>
                          )}
                          {can("apps:delete", "app", "*") && x.status !== "installing" && (
                            <DropdownMenuItem destructive onSelect={() => setDeleting(x)}>
                              <Trash2 aria-hidden />
                              Delete on {x._instanceName}…
                            </DropdownMenuItem>
                          )}
                        </>
                      )}
                    />
                  ) : <RowActions
                    r={r}
                    busy={busy(r._instance)}
                    readOnly={readOnly.has(r._instance ?? "local")}
                    onInstall={() => again(r)}
                    onDelete={() => setDeleting(r)}
                  />}
                </TD>
              </TR>
            </InstanceProvider>
              );
            }}
          />
        </TBody>
      </Table>
      )}
      <ConfirmDialog
        open={deleting !== null}
        onOpenChange={(o) => {
          if (!o) {
            setDeleting(null);
            del.reset();
          }
        }}
        title={`Delete ${deleting ? runtimeLabel(deleting) : "runtime"}${showInstance && deleting ? ` on ${deleting._instanceName}` : ""}?`}
        description={
          used.length > 0
            ? `${used.join(", ")} ${used.length === 1 ? "uses" : "use"} this version. Change ${used.length === 1 ? "that app" : "those apps"} to another version under Settings first, or delete ${used.length === 1 ? "it" : "them"}.`
            : "npme deletes the files of this version. You can install it again later."
        }
        confirmLabel="Delete runtime"
        destructive
        pending={del.isPending}
        problem={del.error ? toProblem(del.error) : null}
        onConfirm={async () => {
          if (!deleting) return;
          await del.mutateAsync({ kind: deleting.kind as Kind, version: deleting.version, instance: deleting._instance });
          toast({ title: "Runtime deleted", description: runtimeLabel(deleting) });
        }}
      />
    </>
  );
}

const sortInstalled = (list: Row[]) =>
  [...list].sort((a, b) => a.kind.localeCompare(b.kind) || b.version.localeCompare(a.version, undefined, { numeric: true }) || a._instanceName.localeCompare(b._instanceName));

/** Newest version per major line first; the other versions of each line are folded away. */
function majorLines(list: AvailableRuntime[]): { major: string; newest: AvailableRuntime; older: AvailableRuntime[] }[] {
  const lines = new Map<string, AvailableRuntime[]>();
  for (const a of list) {
    const major = a.kind === "php" ? a.version.split(".").slice(0, 2).join(".") : a.version.split(".")[0];
    lines.set(major, [...(lines.get(major) ?? []), a]);
  }
  return [...lines.entries()].map(([major, vs]) => ({ major, newest: vs[0], older: vs.slice(1) }));
}

function AvailableRow({
  a,
  have,
  canWrite,
  pending,
  busy,
  onInstall,
}: {
  a: AvailableRuntime;
  have: Runtime | undefined;
  canWrite: boolean;
  pending: boolean;
  busy: boolean;
  onInstall: () => void;
}) {
  const installed = have?.status === "installed" || have?.status === "installing";
  return (
    <li className="flex flex-wrap items-center gap-x-3 gap-y-1.5 py-2">
      <span className="font-mono text-[13px] font-medium">{a.version}</span>
      {a.lts && <Badge tone="accent">LTS {a.lts}</Badge>}
      <span className="ml-auto flex items-center gap-2">
        {installed ? (
          <span className="text-[13px] text-muted">{have?.status === "installing" ? "Installing…" : "Installed"}</span>
        ) : (
          canWrite && (
            <Button variant="secondary" size="sm" onClick={onInstall} pending={pending} disabled={busy}>
              <Download aria-hidden />
              Install
            </Button>
          )
        )}
      </span>
    </li>
  );
}

/**
 * The versions that can be installed on the current instance (InstanceProvider), grouped by kind with LTS badges.
 * data = that instance's list-runtimes answer; busy = an install runs there.
 */
function AvailableCards({ data, install, busy }: { data: RuntimeList; install: Install; busy: boolean }) {
  const can = useCan();
  const inst = useInstance();
  const canWrite = can("apps:write", "app", "*");
  const have = useMemo(() => new Map((data.installed ?? []).map((r) => [key(r), r])), [data]);
  const available = data.available ?? [];
  const pendingKey = install.isPending && install.variables && (install.variables.instance ?? null) === inst ? key(install.variables) : "";
  const run = (r: { kind: Kind; version: string }) =>
    install.mutate(
      { ...r, instance: inst },
      { onSuccess: () => toast({ title: "Installing the runtime", description: `${runtimeLabel(r)} downloads in the background.` }) },
    );
  return (
    <>
      {kinds.map((k) => {
        const list = available.filter((a) => a.kind === k.kind);
        return (
          <Card key={k.kind}>
            <CardHeader title={`Available ${k.title} versions`} description={k.source} />
            <CardContent>
              {k.kind === "node" && data.error ? (
                <p className="rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-2.5 text-[13px] break-words">The Node.js versions could not be loaded: {data.error}</p>
              ) : list.length === 0 ? (
                <p className="text-sm text-muted">No version is available for this machine.</p>
              ) : (
                <ul className="divide-y divide-line">
                  {majorLines(list).map((line) => (
                    <li key={line.major} className="py-1">
                      <ul>
                        <AvailableRow
                          a={line.newest}
                          have={have.get(key(line.newest))}
                          canWrite={canWrite}
                          busy={busy}
                          pending={pendingKey === key(line.newest)}
                          onInstall={() => run({ kind: k.kind, version: line.newest.version })}
                        />
                      </ul>
                      {line.older.length > 0 && (
                        <details className="group pb-1">
                          <summary className="flex cursor-pointer list-none items-center gap-1 text-[13px] text-muted hover:text-ink [&::-webkit-details-marker]:hidden">
                            <ChevronRight className="size-3.5 transition-transform group-open:rotate-90" aria-hidden />
                            {line.older.length} older {k.title} {line.major} {line.older.length === 1 ? "version" : "versions"}
                          </summary>
                          <ul className="ml-5 divide-y divide-line">
                            {line.older.map((a) => (
                              <AvailableRow
                                key={a.version}
                                a={a}
                                have={have.get(key(a))}
                                canWrite={canWrite}
                                busy={busy}
                                pending={pendingKey === key(a)}
                                onInstall={() => run({ kind: k.kind, version: a.version })}
                              />
                            ))}
                          </ul>
                        </details>
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </CardContent>
          </Card>
        );
      })}
    </>
  );
}

const noReadOnly = new Set<string>();

/**
 * Runtimes tab of /apps for one instance: the installed Node.js and PHP versions (status, size, the apps that use them,
 * Delete) and the versions that can be installed. An install runs in the background; the list refetches every 5 s
 * while one runs.
 */
export function RuntimesTab() {
  const inst = useInstance();
  const runtimes = useRuntimes();
  const install = useInstallRuntime();
  return (
    <QueryState query={runtimes} loading={<SkeletonRows rows={4} />}>
      {(data) => {
        const installed = sortInstalled((data.installed ?? []).map((r) => ({ ...r, _instance: inst, _instanceName: "" })));
        const busy = install.isPending || installed.some((r) => r.status === "installing");
        return (
          <div className="space-y-6">
            <Card>
              <CardHeader title="Installed" description="Versions on this instance. An app uses one of them; several versions can stay side by side." />
              <CardContent>
                {installed.length === 0 ? (
                  <p className="text-sm text-muted">No runtime is installed yet. Install a Node.js or PHP version below, then create an app.</p>
                ) : (
                  <InstalledTable list={installed} showInstance={false} readOnly={noReadOnly} busy={() => busy} install={install} />
                )}
              </CardContent>
            </Card>
            <ProblemAlert problem={install.error ? toProblem(install.error) : null} />
            <AvailableCards data={data} install={install} busy={busy} />
          </div>
        );
      }}
    </QueryState>
  );
}

const pickList = (b: unknown) => [b as RuntimeList];

/**
 * Runtimes tab under All on a controller: the installed runtimes of every instance in one table (each row acts on its
 * instance) and the versions that can be installed on the instance picked under "Runs on". Instances where apps
 * cannot run (list-runtimes answers apps_disabled) are named instead of listed.
 */
export function AllRuntimesTab() {
  const install = useInstallRuntime();
  const [installing, setInstalling] = useState(false);
  const live = useLiveFleet<RuntimeList>("list-runtimes", {}, pickList, { key: runtimesLiveKey, refetchInterval: installing ? 5_000 : false });
  const entries = live.query.data;
  const rows = useMemo(
    () => sortInstalled((entries ?? []).flatMap((e) => (e.installed ?? []).map((r) => ({ ...r, _instance: e._instance, _instanceName: e._instanceName })))),
    [entries],
  );
  const anyInstalling = rows.some((r) => r.status === "installing");
  if (anyInstalling !== installing) setInstalling(anyInstalling);
  const readOnly = useReadOnlyInstances(live.instances);
  const [picked, setPicked] = useState<InstanceRef>(null);
  const off = (live.instances ?? []).filter((i) => i.error === "apps_disabled");
  const banners = (live.instances ?? []).filter((i) => i.error !== "apps_disabled");
  const busy = (instance: InstanceRef) =>
    (install.isPending && (install.variables?.instance ?? null) === instance) || rows.some((r) => r._instance === instance && r.status === "installing");
  const pickedData = entries?.find((e) => e._instance === picked);
  const pickedOff = off.find((i) => i.ref === picked);
  return (
    <div className="space-y-6">
      <InstanceBanners instances={live.instances && banners} what="runtimes" />
      {off.length > 0 && (
        <p className="text-[13px] text-muted">
          Apps cannot run on {instanceSetText(off.map((i) => i.name), (live.instances ?? []).length)}, so {off.length === 1 ? "it has" : "they have"} no runtimes. Pick{" "}
          {off.length === 1 ? "it" : "one"} in the selector to see why.
        </p>
      )}
      <Card>
        <CardHeader title="Installed" description="Versions on every instance. An app uses one of its instance's versions; several versions can stay side by side." />
        <CardContent>
          {live.query.isPending ? (
            <SkeletonRows rows={4} />
          ) : live.query.isError ? (
            <ProblemAlert problem={toProblem(live.query.error)} />
          ) : rows.length === 0 ? (
            <p className="text-sm text-muted">No runtime is installed yet. Install a Node.js or PHP version below, then create an app.</p>
          ) : (
            <InstalledTable list={rows} instances={live.instances} showInstance readOnly={readOnly} busy={busy} install={install} />
          )}
        </CardContent>
      </Card>
      <ProblemAlert problem={install.error ? toProblem(install.error) : null} />
      <div className="max-w-sm">
        <RunsOnField value={picked} onChange={setPicked} />
      </div>
      <InstanceProvider value={picked}>
        {pickedData ? (
          <AvailableCards key={picked ?? "local"} data={pickedData} install={install} busy={busy(picked)} />
        ) : pickedOff ? (
          <p className="text-sm text-muted">Apps cannot run on {pickedOff.name}. Pick another instance under Runs on.</p>
        ) : (
          live.query.isPending && <SkeletonRows rows={4} />
        )}
      </InstanceProvider>
    </div>
  );
}
