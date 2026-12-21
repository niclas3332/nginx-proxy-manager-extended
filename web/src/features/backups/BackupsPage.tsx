import { Download, LoaderCircle, RotateCcw, Trash2, Upload } from "lucide-react";
import { useId, useMemo, useRef, useState } from "react";
import type { Problem } from "../../api/client";
import { qk } from "../../api/keys";
import { CodeBlock } from "../../components/CodeBlock";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Badge, type BadgeTone } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Checkbox } from "../../components/ui/checkbox";
import { Skeleton } from "../../components/ui/skeleton";
import { DataTableRows, DataTableToolbar, NoMatch, SortTH, useDataTable } from "../../components/ui/data-table";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { toast } from "../../components/ui/toast";
import { formatBytes, formatDateTime } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useCan, useMe } from "../auth/useMe";
import { useAnalyticsSettings } from "../hosts/api";
import {
  backupDownloadPath,
  backupsLiveKey,
  orphanedLiveKey,
  uploadBackup,
  saveBackupSettings,
  useBackups,
  useBackupSettings,
  useCreateBackup,
  useDeleteBackup,
  useDeleteOrphaned,
  type Backup,
  type BackupList,
  type BackupSettingsOutput,
  type OrphanedFolder,
} from "./api";
import { BackupSettingsForm } from "./BackupSettingsForm";
import { canDownload } from "./model";
import { OrphanedAppsCard } from "./OrphanedAppsCard";
import { RemoteCard } from "./RemoteCard";
import { RestoreDialog } from "./RestoreDialog";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider, useInstance, type InstanceRef } from "../fleet/instance";
import { useReadOnlyInstances } from "../fleet/listUtil";
import { rowKey, useFleetInstances, useLiveFleet, useSelection, type Tagged } from "../fleet/lists";
import { FleetSettings, type ApplySpec, type SettingField } from "../fleet/FleetSettings";
import { onOff } from "../fleet/settingsOverview";
import { RunsOnField, useSelectedRemote } from "../fleet/RunsOn";

const kindMeta: Record<Backup["kind"], { label: string; tone: BadgeTone }> = {
  manual: { label: "Manual", tone: "accent" },
  scheduled: { label: "Scheduled", tone: "neutral" },
  pre_restore: { label: "Before restore", tone: "warn" },
  uploaded: { label: "Uploaded", tone: "neutral" },
};

function CreateCard({ running, appsMode }: { running: BackupList["running"]; appsMode: boolean }) {
  const create = useCreateBackup();
  const [withAnalytics, setWithAnalytics] = useState(false);
  const [withApps, setWithApps] = useState(false);
  const can = useCan();
  // Analytics off (or not stored) answers analytics_unavailable; a backup with analytics would fail with 503.
  const analytics = useAnalyticsSettings(can("analytics:read", "any"));
  const analyticsOff = analytics.isError && toProblem(analytics.error).code === "analytics_unavailable";
  const id = useId();
  const appsId = useId();
  const busy = create.isPending || running !== null;
  return (
    <Card>
      <CardHeader title="Create a backup" description="A backup holds the whole configuration, all secrets and the site files. The file is encrypted with the master key of the instance that makes it." />
      <CardContent className="space-y-3">
        <div className="flex items-center gap-2">
          <Checkbox id={id} checked={withAnalytics} onCheckedChange={(c) => setWithAnalytics(c === true)} disabled={busy || analyticsOff} />
          <label htmlFor={id} className="text-sm">
            Include analytics (can be large; needs analytics storage to be on)
            {analyticsOff && <span className="block text-[13px] text-muted">Analytics storage is off, so there is nothing to include.</span>}
          </label>
        </div>
        {appsMode && (
          <div className="flex items-center gap-2">
            <Checkbox id={appsId} checked={withApps} onCheckedChange={(c) => setWithApps(c === true)} disabled={busy} />
            <label htmlFor={appsId} className="text-sm">
              Include the app files (active and previous version and the data folder of every app; can be large)
            </label>
          </div>
        )}
        <ProblemAlert problem={create.error ? toProblem(create.error) : null} />
        <div className="flex flex-wrap items-center gap-3">
          <Button
            onClick={() => create.mutate({ includeAnalytics: withAnalytics && !analyticsOff, includeApps: appsMode && withApps })}
            disabled={busy}
            pending={create.isPending}
          >
            Create backup
          </Button>
          {running && (
            <p role="status" className="flex items-center gap-2 text-sm text-muted">
              <LoaderCircle className="size-4 animate-spin" aria-hidden />
              Writing <span className="font-mono text-[13px]">{running.name}</span>…
            </p>
          )}
        </div>
      </CardContent>
    </Card>
  );
}

function UploadCard() {
  const inst = useInstance();
  const id = useId();
  const input = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [progress, setProgress] = useState<{ loaded: number; total: number } | null>(null);
  const [problem, setProblem] = useState<Problem | null>(null);
  const uploading = progress !== null;

  const send = async () => {
    if (!file) return;
    setProblem(null);
    setProgress({ loaded: 0, total: file.size });
    try {
      const b = await uploadBackup(file, (loaded, total) => setProgress({ loaded, total }), new AbortController().signal, inst);
      toast({ title: "Backup uploaded", description: b.name });
      setFile(null);
      if (input.current) input.current.value = "";
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setProgress(null);
    }
  };

  return (
    <Card>
      <CardHeader title="Upload a backup" description="Add a .npmebak file from another npme instance. npme checks it before listing it." />
      <CardContent className="space-y-3">
        <div>
          <label htmlFor={id} className="mb-1.5 block text-sm font-medium">
            Backup file (.npmebak)
          </label>
          <input
            ref={input}
            id={id}
            type="file"
            accept=".npmebak"
            disabled={uploading}
            onChange={(e) => {
              setFile(e.target.files?.[0] ?? null);
              setProblem(null);
            }}
            className="block w-full text-sm text-muted file:mr-3 file:h-9 file:rounded-md file:border file:border-line file:bg-surface file:px-3.5 file:text-sm file:font-medium file:text-ink hover:file:bg-raised disabled:opacity-60"
          />
        </div>
        {progress && file && (
          <p role="status" className="text-[13px] text-muted">
            Uploading {file.name}: {formatBytes(progress.loaded)} of {formatBytes(progress.total)}
            {progress.loaded >= progress.total && ". npme is checking the file…"}
          </p>
        )}
        <ProblemAlert problem={problem} />
        <Button onClick={send} disabled={!file || uploading} pending={uploading}>
          <Upload aria-hidden />
          Upload backup
        </Button>
      </CardContent>
    </Card>
  );
}

type Row = Tagged<Backup>;

/**
 * The backups. showInstance: rows of every instance with an Instance column; download, restore and delete act on the
 * row's instance (rows of an instance in readOnly keep only the download). onRestore absent: no Restore buttons
 * (restore needs a login session here; another instance accepts it through the controller).
 */
function BackupsTable({
  rows,
  showInstance,
  readOnly,
  onRestore,
  download,
}: {
  rows: Row[];
  showInstance: boolean;
  readOnly: Set<string>;
  onRestore?: (b: Row) => void;
  download: boolean;
}) {
  const del = useDeleteBackup();
  const yesNo = (v: boolean) => (v ? "yes" : "no");
  const table = useDataTable(rows, {
    search: (b) => [b.name, kindMeta[b.kind]?.label, b.npme_version, b._instanceName],
    filters: [
      { key: "kind", label: "Kind", value: (b) => b.kind, labelOf: (k) => kindMeta[k as Row["kind"]]?.label ?? k },
      { key: "analytics", label: "Analytics", value: (b) => yesNo(b.includes_analytics) },
      { key: "remote", label: "Remote", value: (b) => b.remote || "none", labelOf: (v) => (v === "uploaded" ? "Uploaded" : v === "failed" ? "Upload failed" : "Not uploaded") },
      ...(showInstance ? [{ key: "instance", label: "Instance", value: (b: Row) => b._instance ?? "local", labelOf: (k: string) => rows.find((r) => (r._instance ?? "local") === k)?._instanceName ?? k }] : []),
    ],
    sorts: {
      name: (b) => b.name,
      kind: (b) => kindMeta[b.kind]?.label,
      created: { value: (b) => b.created_at, desc: true },
      size: { value: (b) => b.size_bytes, desc: true },
      version: (b) => b.npme_version,
      ...(showInstance ? { instance: (b: Row) => b._instanceName } : {}),
    },
    groups: [
      ...(showInstance ? [{ key: "instance", label: "Group by instance", value: (b: Row) => ({ key: b._instance ?? "local", name: b._instanceName }) }] : []),
      { key: "kind", label: "Group by kind", value: (b) => kindMeta[b.kind]?.label ?? b.kind },
    ],
    initial: { sort: { key: "created", dir: "desc" } },
  });
  if (rows.length === 0) return <EmptyState title="No backups yet" description="Create one above, or set a schedule." />;
  return (
    <div>
      <DataTableToolbar table={table} label="Search backups" />
      {table.empty ? (
        <NoMatch table={table} what="backups" />
      ) : (
    <div className="overflow-x-auto">
      <Table>
        <THead>
          <TR>
            <SortTH table={table} sortKey="name">Name</SortTH>
            {showInstance && <SortTH table={table} sortKey="instance">Instance</SortTH>}
            <SortTH table={table} sortKey="kind">Kind</SortTH>
            <SortTH table={table} sortKey="created">Created</SortTH>
            <SortTH table={table} sortKey="size" className="text-right">Size</SortTH>
            <SortTH table={table} sortKey="version">npme</SortTH>
            <TH>Analytics</TH>
            <TH>Apps</TH>
            <TH>Remote</TH>
            <TH>
              <span className="sr-only">Actions</span>
            </TH>
          </TR>
        </THead>
        <TBody>
          <DataTableRows table={table} colSpan={showInstance ? 10 : 9} row={(b) => {
            const k = kindMeta[b.kind];
            const where = showInstance ? ` on ${b._instanceName}` : "";
            return (
              <TR key={`${b._instance ?? "local"}:${b.name}`}>
                <TD className="font-mono text-xs break-all">
                  {b.name}
                  {!b.valid && (
                    <Badge tone="danger" dot className="ml-2">
                      Invalid
                    </Badge>
                  )}
                </TD>
                {showInstance && (
                  <TD className="max-w-28 sm:max-w-40">
                    <span className="block truncate text-[13px]">{b._instanceName}</span>
                  </TD>
                )}
                <TD>
                  <Badge tone={k.tone}>{k.label}</Badge>
                </TD>
                <TD className="whitespace-nowrap">{formatDateTime(b.created_at)}</TD>
                <TD className="text-right whitespace-nowrap tabular-nums">{formatBytes(b.size_bytes)}</TD>
                <TD>{b.npme_version}</TD>
                <TD>{b.includes_analytics ? "yes" : "no"}</TD>
                <TD>{b.includes_apps ? `${b.apps.apps} (${formatBytes(b.apps.bytes)})` : "no"}</TD>
                <TD>
                  {b.remote === "uploaded" && <Badge tone="neutral">Uploaded</Badge>}
                  {b.remote === "failed" && (
                    <Badge tone="danger" dot>
                      Upload failed
                    </Badge>
                  )}
                </TD>
                <TD>
                  <div className="flex justify-end gap-1.5">
                    {download && (
                      <Button asChild variant="secondary" size="sm">
                        <a href={backupDownloadPath(b.name, b._instance)} download aria-label={`Download ${b.name}${where}`}>
                          <Download aria-hidden />
                          Download
                        </a>
                      </Button>
                    )}
                    {onRestore && !readOnly.has(b._instance ?? "local") && (
                      <Button variant="secondary" size="sm" disabled={!b.valid} onClick={() => onRestore(b)} aria-label={`Restore ${b.name}${where}`}>
                        <RotateCcw aria-hidden />
                        Restore
                      </Button>
                    )}
                    {!readOnly.has(b._instance ?? "local") && (
                      <ConfirmDialog
                        trigger={
                          <Button variant="ghost" size="sm" aria-label={`Delete ${b.name}${where}`}>
                            <Trash2 aria-hidden />
                            Delete
                          </Button>
                        }
                        title={`Delete this backup${where}?`}
                        description={<span className="font-mono text-xs break-all">{b.name}</span>}
                        confirmLabel="Delete backup"
                        destructive
                        pending={del.isPending}
                        problem={del.error ? toProblem(del.error) : null}
                        onConfirm={() => del.mutateAsync({ name: b.name, instance: b._instance })}
                      />
                    )}
                  </div>
                </TD>
              </TR>
            );
          }} />
        </TBody>
      </Table>
    </div>
      )}
    </div>
  );
}

type LastRestore = NonNullable<BackupSettingsOutput["last_restore"]>;

const nginxWarnings: Record<string, string> = {
  nginx_config_invalid: "nginx rejected the restored configuration at the first start after the restore.",
  nginx_reload_failed: "nginx did not load the restored configuration at the first start after the restore.",
  internal_error: "npme could not apply the restored configuration at the first start after the restore.",
};

/**
 * The result of the last restore when it needs attention: a failure, analytics not restored, nginx not running the
 * restored configuration, or app folders that were moved aside.
 */
function LastRestoreNotice({ lr, instanceName }: { lr: LastRestore; instanceName?: string }) {
  const apps = lr.apps_moved_aside ?? [];
  if (lr.status === "ok" && !lr.warning && apps.length === 0) return null;
  const failed = lr.status === "failed";
  return (
    <div
      role={failed ? "alert" : "status"}
      className={`space-y-2 rounded-lg border px-3.5 py-3 text-sm ${failed ? "border-danger/40 bg-danger-soft" : "border-warn/40 bg-warn-soft"}`}
    >
      <p className="font-medium">
        {instanceName ? `Last restore on ${instanceName}` : "Last restore"} ({formatDateTime(lr.at)}, <span className="font-mono text-xs break-all">{lr.backup}</span>):{" "}
        {failed ? "failed" : lr.status === "partial" ? "configuration restored, analytics not" : "restored"}
      </p>
      {failed && (
        <p>
          npme runs with the data it had before the restore.{lr.error && <span className="break-words"> Error: {lr.error}</span>}
        </p>
      )}
      {lr.status === "partial" && lr.error && <p className="break-words">{lr.error}</p>}
      {lr.warning && (
        <div className="space-y-1.5">
          <p>
            {nginxWarnings[lr.warning] ?? lr.warning} nginx runs with its last working configuration, which can lack certificates created after the
            backup. Fix the hosts, or restore the backup of the state before the restore
            {lr.pre_restore && (
              <>
                {" "}
                (<span className="font-mono text-xs break-all">{lr.pre_restore}</span>)
              </>
            )}
            .
          </p>
          {lr.warning_detail && <CodeBlock text={lr.warning_detail} />}
        </div>
      )}
      {apps.length > 0 && (
        <div>
          <p>These apps were not in the backup. Their folders, with the app data, were moved aside instead of being deleted:</p>
          <ul className="my-1 list-disc pl-5">
            {apps.map((a) => (
              <li key={a.id}>
                {a.name}: <span className="font-mono text-xs break-all">{a.path}</span>
              </li>
            ))}
          </ul>
          <p className="text-[13px] text-muted">Delete a folder under "Moved app folders" below when you do not need its data any more.</p>
        </div>
      )}
    </div>
  );
}

const noReadOnly = new Set<string>();

/**
 * /backups: create, schedule, download, upload, delete and restore backups of the whole instance. Under All on a
 * controller: the backups of every instance in one list (create and upload ask on which instance); the schedule, the
 * remote copy, moved app folders and restore need one selected instance.
 */
export function BackupsPage() {
  const fleet = useFleetInstances();
  const sel = useSelection();
  const remote = useSelectedRemote();
  const all = fleet.isController && sel.value === "all";
  return <InstanceProvider value={remote}>{all ? <AllBackups /> : <BackupsContent />}</InstanceProvider>;
}

function BackupsContent() {
  const remote = useInstance();
  const backups = useBackups();
  const settings = useBackupSettings();
  const me = useMe();
  const [restoring, setRestoring] = useState<string | null>(null);
  // Restore needs a login session (here; another instance accepts it through the controller), never an API token.
  const session = me.data?.kind === "session";
  return (
    <>
      <PageHeader title="Backups" description="Copies of the whole instance: configuration, users, tokens, secrets, site files and optionally analytics." />
      <div className="space-y-6">
        {settings.data?.last_restore && <LastRestoreNotice lr={settings.data.last_restore} />}
        <QueryState query={backups} loading={<Skeleton className="h-40" />}>
          {(list) => (
            <>
              <div className="grid gap-6 lg:grid-cols-2">
                <CreateCard running={list.running} appsMode={settings.data?.apps_mode ?? false} />
                <UploadCard />
              </div>
              <Card>
                <CardHeader
                  title="Backups"
                  description={`${formatBytes(list.total_bytes)} used, ${formatBytes(list.free_bytes)} free in ${list.directory}`}
                />
                <CardContent>
                  <BackupsTable
                    rows={(list.backups ?? []).map((b) => ({ ...b, _instance: remote, _instanceName: "" }))}
                    showInstance={false}
                    readOnly={noReadOnly}
                    onRestore={session ? (b) => setRestoring(b.name) : undefined}
                    download={canDownload(me.data?.grants)}
                  />
                </CardContent>
              </Card>
            </>
          )}
        </QueryState>
        <Card>
          <CardHeader title="Schedule" description="npme can back itself up. Scheduled backups older than the keep count are deleted after a successful run." />
          <CardContent>
            <QueryState query={settings} loading={<Skeleton className="h-40" />}>
              {(s) => <BackupSettingsForm saved={s} />}
            </QueryState>
          </CardContent>
        </Card>
        {settings.data && <RemoteCard saved={settings.data} />}
        <OrphanedAppsCard />
      </div>
      {restoring && <RestoreDialog key={restoring} name={restoring} onClose={() => setRestoring(null)} />}
    </>
  );
}

/** Create and upload on the instance picked under "Runs on" (one per page visit; this instance first). */
function PickedCards({ running }: { running: BackupList["running"] }) {
  const settings = useBackupSettings();
  return (
    <div className="grid gap-6 lg:grid-cols-2">
      <CreateCard running={running} appsMode={settings.data?.apps_mode ?? false} />
      <UploadCard />
    </div>
  );
}

const pickList = (b: unknown) => [b as BackupList];

const pickSettings = (b: unknown) => [b as BackupSettingsOutput];
const pickOrphaned = (b: unknown) => (b as { folders?: OrphanedFolder[] | null }).folders ?? [];
const weekdayNames = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
/** Zero time of Go ("0001-01-01…") means "never". */
const realTime = (iso: string) => (iso && !iso.startsWith("0001") ? formatDateTime(iso) : null);

/** The backup settings of every instance; the remote target stays per instance (it has secrets). */
const settingFields: SettingField<BackupSettingsOutput>[] = [
  {
    label: "Schedule",
    text: (s) => (s.settings.schedule === "off" ? "off" : s.settings.schedule === "weekly" ? `weekly on ${weekdayNames[s.settings.weekday] ?? s.settings.weekday} at ${s.settings.time}` : `daily at ${s.settings.time}`),
    shared: true,
  },
  { label: "Keep scheduled backups", text: (s) => String(s.settings.keep), shared: true },
  { label: "Include analytics", text: (s) => onOff(s.settings.include_analytics), shared: true },
  { label: "Include app files", text: (s) => onOff(s.settings.include_apps), shared: true },
  {
    label: "Remote copy",
    text: (s) => {
      const r = s.settings.remote;
      if (r.type === "off") return "off";
      return r.type === "s3" ? `S3 ${r.bucket}${r.prefix ? `/${r.prefix}` : ""}` : `SFTP ${r.host}${r.path ? `:${r.path}` : ""}`;
    },
  },
];

/** Copies the schedule values of source to an instance; its remote target and secrets stay. */
const settingsApply: ApplySpec<BackupSettingsOutput> = {
  scope: "settings:write",
  put: (inst, _target, source) => {
    const s = source.settings;
    return saveBackupSettings(
      { schedule: s.schedule, time: s.time, weekday: s.weekday, keep: s.keep, include_analytics: s.include_analytics, include_apps: s.include_apps },
      inst,
    );
  },
};

/** The schedule form and remote copy card of one instance (InstanceProvider; FleetSettings' edit panel). */
function BackupSettingsBody() {
  const settings = useBackupSettings();
  return (
    <QueryState query={settings} loading={<Skeleton className="h-40" />}>
      {(s) => (
        <div className="space-y-6">
          <BackupSettingsForm saved={s} />
          <RemoteCard saved={s} />
        </div>
      )}
    </QueryState>
  );
}

/**
 * The backup settings of every instance (FleetSettings: shared values once, differing values per instance, edit one
 * instance, Apply to all copies the schedule, never the remote target or its secrets), then the last backup, next run,
 * last remote copy and last restore of every instance (the same live read).
 */
function FleetBackupSettings() {
  const live = useLiveFleet<BackupSettingsOutput>("get-backup-settings", {}, pickSettings, { key: qk.backupSettings, refetchInterval: 60_000 });
  const rows = live.query.data ?? [];
  return (
    <Card>
      <CardHeader title="Schedule and remote copy" description="The backup settings of every instance. Edit shows the forms of one instance." />
      <CardContent className="space-y-5">
        <InstanceBanners instances={live.instances} what="backup settings" />
        {live.query.isPending ? (
          <Skeleton className="h-24" />
        ) : live.query.isError ? (
          <ProblemAlert problem={toProblem(live.query.error)} />
        ) : (
          <>
            {rows.map((s) =>
              s.last_restore ? <LastRestoreNotice key={`lr:${s._instance ?? "local"}`} lr={s.last_restore} instanceName={s._instanceName} /> : null,
            )}
            <FleetSettings op="get-backup-settings" queryKey={qk.backupSettings} what="backup settings" fields={settingFields} apply={settingsApply}>
              <BackupSettingsBody />
            </FleetSettings>
            <div className="overflow-x-auto">
              <Table>
                <THead>
                  <TR>
                    <TH>Instance</TH>
                    <TH>Last backup</TH>
                    <TH>Next run</TH>
                    <TH>Last remote copy</TH>
                  </TR>
                </THead>
                <TBody>
                  {rows.map((s) => {
                    const st = s.state;
                    return (
                      <TR key={s._instance ?? "local"}>
                        <TD className="max-w-40">
                          <span className="block truncate text-[13px] font-medium">{s._instanceName}</span>
                        </TD>
                        <TD className="text-[13px]">
                          {st.last_error ? (
                            <Badge tone="danger" dot>
                              Failed: {st.last_error}
                            </Badge>
                          ) : (
                            (realTime(st.last_success_at) ?? "Never")
                          )}
                        </TD>
                        <TD className="text-[13px] whitespace-nowrap">{realTime(s.next_run_at) ?? "–"}</TD>
                        <TD className="text-[13px]">
                          {s.settings.remote.type === "off" ? (
                            "–"
                          ) : st.last_upload_error ? (
                            <Badge tone="danger" dot>
                              Upload failed: {st.last_upload_error}
                            </Badge>
                          ) : (
                            (realTime(st.last_upload_at) ?? "Never")
                          )}
                        </TD>
                      </TR>
                    );
                  })}
                </TBody>
              </Table>
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}

/** The moved app folders of every instance (get-fleet-live list-orphaned-apps); hidden when there are none. */
function FleetOrphanedApps({ readOnly }: { readOnly: Set<string> }) {
  const live = useLiveFleet<OrphanedFolder>("list-orphaned-apps", {}, pickOrphaned, { key: orphanedLiveKey, refetchInterval: 60_000 });
  const del = useDeleteOrphaned();
  const folders = live.query.data ?? [];
  if (folders.length === 0) return null;
  return (
    <Card>
      <CardHeader
        title="Moved app folders"
        description="A restore moved the folders of apps the backup did not have, with their data, instead of deleting them. Delete a folder when you do not need its data any more."
      />
      <CardContent>
        <div className="overflow-x-auto">
          <Table>
            <THead>
              <TR>
                <TH>Folder</TH>
                <TH>Instance</TH>
                <TH>Moved</TH>
                <TH className="text-right">Size</TH>
                <TH>
                  <span className="sr-only">Actions</span>
                </TH>
              </TR>
            </THead>
            <TBody>
              {folders.map((f) => (
                <TR key={rowKey({ ...f, id: f.name })}>
                  <TD className="font-mono text-xs break-all">{f.path}</TD>
                  <TD className="max-w-40 truncate text-[13px]">{f._instanceName}</TD>
                  <TD className="whitespace-nowrap">{formatDateTime(f.at)}</TD>
                  <TD className="text-right whitespace-nowrap tabular-nums">{formatBytes(f.size_bytes)}</TD>
                  <TD>
                    {!readOnly.has(f._instance ?? "local") && (
                      <div className="flex justify-end">
                        <ConfirmDialog
                          trigger={
                            <Button variant="ghost" size="sm" aria-label={`Delete ${f.name} on ${f._instanceName}`}>
                              <Trash2 aria-hidden />
                              Delete
                            </Button>
                          }
                          title={`Delete this folder and the app data in it on ${f._instanceName}?`}
                          description={<span className="font-mono text-xs break-all">{f.path}</span>}
                          confirmLabel="Delete folder"
                          destructive
                          pending={del.isPending}
                          problem={del.error ? toProblem(del.error) : null}
                          onConfirm={() => del.mutateAsync({ name: f.name, instance: f._instance })}
                        />
                      </div>
                    )}
                  </TD>
                </TR>
              ))}
            </TBody>
          </Table>
        </div>
      </CardContent>
    </Card>
  );
}

/**
 * Backups under All on a controller: the backups of every instance (live) with download, restore and delete on the
 * row's instance, create and upload with "Runs on", the settings of every instance and their moved app folders.
 */
function AllBackups() {
  const me = useMe();
  const [restoring, setRestoring] = useState<Row | null>(null);
  const session = me.data?.kind === "session";
  const [running, setRunning] = useState(false);
  const live = useLiveFleet<BackupList>("list-backups", {}, pickList, { key: backupsLiveKey, refetchInterval: running ? 2_000 : 30_000 });
  const lists = live.query.data;
  const anyRunning = lists?.some((l) => l.running !== null) ?? false;
  if (anyRunning !== running) setRunning(anyRunning);
  const rows = useMemo(
    () =>
      (lists ?? [])
        .flatMap((l) => (l.backups ?? []).map((b) => ({ ...b, _instance: l._instance, _instanceName: l._instanceName })))
        .sort((a, b) => b.created_at.localeCompare(a.created_at)),
    [lists],
  );
  const readOnly = useReadOnlyInstances(live.instances);
  const [picked, setPicked] = useState<InstanceRef>(null);
  const pickedRunning = lists?.find((l) => l._instance === picked)?.running ?? null;
  return (
    <>
      <PageHeader title="Backups" description="Copies of the whole instance: configuration, users, tokens, secrets, site files and optionally analytics." />
      <InstanceBanners instances={live.instances} what="backups" />
      <div className="space-y-6">
        <div className="space-y-3">
          <div className="max-w-sm">
            <RunsOnField value={picked} onChange={setPicked} />
          </div>
          <InstanceProvider value={picked}>
            <PickedCards key={picked ?? "local"} running={pickedRunning} />
          </InstanceProvider>
        </div>
        <Card>
          <CardHeader title="Backups" description="The backups of every instance, newest first." />
          <CardContent className="space-y-3">
            {lists && lists.length > 0 && (
              <ul className="space-y-0.5 text-[13px] text-muted">
                {lists.map((l) => (
                  <li key={l._instance ?? "local"}>
                    <span className="font-medium text-ink">{l._instanceName}</span>: {formatBytes(l.total_bytes)} used, {formatBytes(l.free_bytes)} free in{" "}
                    {l.directory}
                    {l.running && <span> (writing {l.running.name}…)</span>}
                  </li>
                ))}
              </ul>
            )}
            {live.query.isPending ? (
              <Skeleton className="h-40" />
            ) : live.query.isError ? (
              <ProblemAlert problem={toProblem(live.query.error)} />
            ) : (
              <BackupsTable
                rows={rows}
                showInstance
                readOnly={readOnly}
                onRestore={session ? setRestoring : undefined}
                download={canDownload(me.data?.grants)}
              />
            )}
          </CardContent>
        </Card>
        <FleetBackupSettings />
        <FleetOrphanedApps readOnly={readOnly} />
      </div>
      {restoring && (
        <InstanceProvider value={restoring._instance}>
          <RestoreDialog key={rowKey({ ...restoring, id: restoring.name })} name={restoring.name} onClose={() => setRestoring(null)} />
        </InstanceProvider>
      )}
    </>
  );
}
