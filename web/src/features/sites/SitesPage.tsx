import { FolderUp, HardDrive, Plus } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import type { Problem } from "../../api/client";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { toast } from "../../components/ui/toast";
import { formatBytes, formatDateTime, formatRelative } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider, instancePath, useInstance } from "../fleet/instance";
import { InstanceGroupSelect, InstanceRows, useGroupedByInstance } from "../fleet/listUtil";
import { rowKey, selectionRef, useFleetInstances, useMergedList, useSelection, type Tagged } from "../fleet/lists";
import { saveSitesSettings, sitesQuery, useSitesSettings, type Site } from "./api";
import { NewSiteDialog } from "./NewSiteDialog";
import { SecurityBadge } from "../security/SecurityBadge";
import { ReleaseBadge } from "./ReleaseSourceCard";

/** "#3 · label" and since when it is live. */
function LiveVersion({ site }: { site: Site }) {
  const v = site.active_version;
  if (!v) return <span className="text-[13px] text-muted">Nothing live yet</span>;
  const since = v.activated_at ?? v.created_at;
  return (
    <span className="block min-w-0">
      <span className="flex min-w-0 items-baseline gap-1.5">
        <span className="font-mono text-[13px] font-medium">#{v.number}</span>
        {v.label && <span className="min-w-0 truncate text-[13px]">{v.label}</span>}
      </span>
      <span className="block text-xs text-muted" title={formatDateTime(since)}>
        Live since {formatRelative(since)}
      </span>
    </span>
  );
}

function Domains({ domains }: { domains: string[] }) {
  if (domains.length === 0) return <span className="text-xs text-muted">No host serves it</span>;
  const shown = domains.slice(0, 2);
  return (
    <span className="flex flex-wrap gap-x-2 gap-y-0.5">
      {shown.map((d) => (
        <span key={d} className="font-mono text-[12.5px] break-all">
          {d}
        </span>
      ))}
      {domains.length > shown.length && <span className="text-xs text-muted">+{domains.length - shown.length} more</span>}
    </span>
  );
}

/** Storage of all site versions and the quota (sites_quota_mb, 0 = no limit); settings:write may change the quota. */
function SitesStorage() {
  const can = useCan();
  const inst = useInstance();
  const settings = useSitesSettings(can("sites:read", "site"));
  const [editing, setEditing] = useState(false);
  const [value, setValue] = useState("");
  const [problem, setProblem] = useState<Problem | null>(null);
  const [saving, setSaving] = useState(false);
  const data = settings.data;
  if (!data) return null;
  const quota = data.sites_quota_mb * 1024 * 1024;
  const percent = quota > 0 ? Math.min(100, Math.round((data.used_bytes / quota) * 100)) : 0;
  const save = async () => {
    setSaving(true);
    setProblem(null);
    try {
      await saveSitesSettings(Number(value) || 0, inst);
      toast({ title: "Sites quota saved" });
      setEditing(false);
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setSaving(false);
    }
  };
  return (
    <div className="mb-4 rounded-lg border border-line bg-surface px-4 py-3">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <HardDrive aria-hidden className="size-4 text-muted" />
        <span className="text-[13px]">
          {quota > 0 ? (
            <>
              <span className="font-medium">{formatBytes(data.used_bytes)}</span> of {formatBytes(quota)} used by all sites ({percent}%)
            </>
          ) : (
            <>
              <span className="font-medium">{formatBytes(data.used_bytes)}</span> used by all sites, no quota
            </>
          )}
        </span>
        {can("settings:write", "*") && !editing && (
          <Button
            variant="ghost"
            size="sm"
            className="ml-auto"
            onClick={() => {
              setValue(String(data.sites_quota_mb));
              setProblem(null);
              setEditing(true);
            }}
          >
            Change quota
          </Button>
        )}
      </div>
      {quota > 0 && (
        <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-line" role="presentation">
          <div className={percent >= 90 ? "h-full bg-danger" : "h-full bg-accent"} style={{ width: `${percent}%` }} />
        </div>
      )}
      {editing && (
        <form
          className="mt-3 flex flex-wrap items-end gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            void save();
          }}
        >
          <label className="grid gap-1 text-[13px]">
            Quota in MiB (0 = no limit)
            <Input type="number" min={0} className="w-40" value={value} onChange={(e) => setValue(e.target.value)} />
          </label>
          <Button type="submit" size="sm" disabled={saving}>
            Save
          </Button>
          <Button type="button" variant="ghost" size="sm" onClick={() => setEditing(false)}>
            Cancel
          </Button>
          <p className="w-full text-xs text-muted">A deploy that would make all site versions larger than the quota is refused. A lower quota deletes nothing.</p>
          <ProblemAlert problem={problem} className="w-full" />
        </form>
      )}
    </div>
  );
}

/** /sites: every static site with its live version, domains, last change and GitHub release source. */
export function SitesPage() {
  // One selected instance (A19): its storage and quota show; with All the quota card is left out (it is per instance).
  const selection = useSelection();
  return (
    <InstanceProvider value={selectionRef(selection.value) ?? null}>
      <SitesPageBody />
    </InstanceProvider>
  );
}

function SitesPageBody() {
  const can = useCan();
  const fleet = useFleetInstances();
  const selection = useSelection();
  const showInstance = fleet.isController && selection.value === "all";
  const grouped = useGroupedByInstance();
  const { query: sites, instances } = useMergedList({
    op: "list-sites",
    local: sitesQuery,
    pick: (b) => (b as { sites?: Site[] | null }).sites ?? [],
  });
  const [creating, setCreating] = useState(false);
  const addButton = can("sites:write", "site") && (
    <Button onClick={() => setCreating(true)}>
      <Plus aria-hidden />
      New site
    </Button>
  );
  return (
    <>
      <PageHeader
        title="Sites"
        description="Static websites, for example a React or Vite build, that npme stores and serves itself. Upload a build or deploy it from GitHub; a host of kind Static site makes it reachable under a domain."
        actions={addButton}
      />
      {!showInstance && <SitesStorage />}
      <InstanceBanners instances={instances} what="sites" />
      {fleet.isController && (
        <div className="mb-4 flex justify-end">
          <InstanceGroupSelect />
        </div>
      )}
      <QueryState
        query={sites}
        empty={
          <EmptyState
            icon={<FolderUp />}
            title="No sites yet"
            description="Create a site, drop the build folder of your website on it, and serve it with a host."
            action={addButton}
          />
        }
      >
        {(list: Tagged<Site>[]) => (
          <Table>
            <THead>
              <tr>
                <TH>Name</TH>
                {showInstance && <TH>Instance</TH>}
                <TH>Live version</TH>
                <TH className="hidden md:table-cell">Domains</TH>
                <TH className="hidden lg:table-cell">Last change</TH>
                <TH className="hidden sm:table-cell">GitHub</TH>
              </tr>
            </THead>
            <TBody>
              <InstanceRows
                items={[...list].sort((a, b) => a.name.localeCompare(b.name) || a._instanceName.localeCompare(b._instanceName))}
                grouped={grouped}
                colSpan={5 + (showInstance ? 1 : 0)}
                row={(s) => (
                  <TR key={rowKey(s)} className="relative">
                    <TD className="max-w-40 sm:max-w-56">
                      <Link to={instancePath(s._instance, `/sites/${s.id}`)} className="block truncate font-medium after:absolute after:inset-0 hover:underline">
                        {s.name}
                      </Link>
                      <span className="block text-xs text-muted">
                        {s.versions_count} {s.versions_count === 1 ? "version" : "versions"}, {formatBytes(s.storage_bytes)}
                      </span>
                      <InstanceProvider value={s._instance}>
                        <SecurityBadge kind="site" id={s.id} />
                      </InstanceProvider>
                    </TD>
                    {showInstance && (
                      <TD className="max-w-28 sm:max-w-40">
                        <span className="block truncate text-[13px]">{s._instanceName}</span>
                      </TD>
                    )}
                    <TD className="max-w-48">
                      <LiveVersion site={s} />
                    </TD>
                    <TD className="hidden max-w-64 md:table-cell">
                      <Domains domains={s.domains ?? []} />
                    </TD>
                    <TD className="hidden text-[13px] whitespace-nowrap lg:table-cell">
                      <span title={formatDateTime(s.updated_at)}>{formatRelative(s.updated_at)}</span>
                    </TD>
                    <TD className="hidden sm:table-cell">
                      {s.release ? <ReleaseBadge enabled={s.release.enabled} result={s.release.last_result} /> : <span className="text-xs text-muted">–</span>}
                    </TD>
                  </TR>
                )}
              />
            </TBody>
          </Table>
        )}
      </QueryState>
      <NewSiteDialog open={creating} onOpenChange={setCreating} />
    </>
  );
}
