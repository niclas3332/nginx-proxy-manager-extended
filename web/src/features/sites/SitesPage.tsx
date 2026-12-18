import { FolderUp, Plus } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { QueryState } from "../../components/QueryState";
import { Button } from "../../components/ui/button";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { formatBytes, formatDateTime, formatRelative } from "../../lib/format";
import { useCan } from "../auth/useMe";
import { useSites, type Site } from "./api";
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

/** /sites: every static site with its live version, domains, last change and GitHub release source. */
export function SitesPage() {
  const can = useCan();
  const sites = useSites();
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
        {(list) => (
          <Table>
            <THead>
              <tr>
                <TH>Name</TH>
                <TH>Live version</TH>
                <TH className="hidden md:table-cell">Domains</TH>
                <TH className="hidden lg:table-cell">Last change</TH>
                <TH className="hidden sm:table-cell">GitHub</TH>
              </tr>
            </THead>
            <TBody>
              {[...list]
                .sort((a, b) => a.name.localeCompare(b.name))
                .map((s) => (
                  <TR key={s.id} className="relative">
                    <TD className="max-w-40 sm:max-w-56">
                      <Link to={`/sites/${s.id}`} className="block truncate font-medium after:absolute after:inset-0 hover:underline">
                        {s.name}
                      </Link>
                      <span className="block text-xs text-muted">
                        {s.versions_count} {s.versions_count === 1 ? "version" : "versions"}, {formatBytes(s.storage_bytes)}
                      </span>
                      <SecurityBadge kind="site" id={s.id} />
                    </TD>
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
                ))}
            </TBody>
          </Table>
        )}
      </QueryState>
      <NewSiteDialog open={creating} onOpenChange={setCreating} />
    </>
  );
}
