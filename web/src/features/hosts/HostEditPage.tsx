import { ArrowLeft, CalendarClock, FileDown, Lock, SearchX } from "lucide-react";
import { useState } from "react";
import { Link, useParams, useSearchParams } from "react-router";
import { ApiError, type Problem } from "../../api/client";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { cn } from "../../lib/cn";
import { formatDateTime } from "../../lib/format";
import { CRITICAL_DAYS, expiryText } from "../dashboard/attention/domains";
import { useDomainExpiry } from "../settings/DomainExpiryCard";
import { useCan } from "../auth/useMe";
import { useInstance, useInstancePath, useListPath } from "../fleet/instance";
import { downloadYaml, exportConfig, safeFileName } from "../config/api";
import { toProblem } from "../../lib/problem";
import { ProblemAlert } from "../../components/ProblemAlert";
import { HostUptimeSection } from "../uptime/HostUptimeSection";
import { useHost, useHosts } from "./api";
import { HostDomainLinks } from "./DomainLinks";
import { HostForm } from "./HostForm";
import { HostLinks } from "./HostLinks";
import { kindMeta } from "./kinds";
import { isKind, kinds, type Kind } from "./model";

function BackLink() {
  const listPath = useListPath();
  return (
    <Link
      to={listPath("/hosts")}
      className="mb-3 inline-flex items-center gap-1.5 rounded text-sm text-muted hover:text-ink"
    >
      <ArrowLeft className="size-4" aria-hidden />
      Hosts
    </Link>
  );
}

/**
 * Downloads one host with the objects it uses as <first domain or name>.npme.yaml (no secrets), from the instance the
 * host lives on.
 */
function ExportYamlButton({ host }: { host: { id: string; name: string; domains?: string[] | null } }) {
  const inst = useInstance();
  const [pending, setPending] = useState(false);
  const [problem, setProblem] = useState<Problem | null>(null);
  const run = async () => {
    setPending(true);
    setProblem(null);
    try {
      const out = await exportConfig({ hostId: host.id }, inst);
      downloadYaml(out.yaml, `${safeFileName(host.domains?.[0] ?? host.name)}.npme.yaml`);
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setPending(false);
    }
  };
  return (
    <>
      <Button variant="secondary" size="sm" onClick={run} pending={pending}>
        <FileDown aria-hidden />
        Export as YAML
      </Button>
      {problem && <ProblemAlert problem={problem} className="basis-full" />}
    </>
  );
}

/**
 * The registration expiry of the registrable domains of a host ("example.com expires on …", or "unknown"), from the
 * domain expiry check of the host's instance. Nothing for a host without domains in the list (streams, IPs).
 */
function DomainExpiryLine({ hostId }: { hostId: string }) {
  const list = useDomainExpiry(useInstance(), true).data;
  const items = (list?.items ?? []).filter((d) => d.hosts?.some((h) => h.id === hostId));
  if (!list || items.length === 0) return null;
  return (
    <ul className="-mt-2 mb-5 space-y-0.5 text-[13px] text-muted">
      {items.map((d) => {
        const days = d.days_left;
        const known = d.expires_at && days !== undefined;
        return (
          <li key={d.domain} className="flex flex-wrap items-center gap-1.5">
            <CalendarClock className="size-3.5 shrink-0" aria-hidden />
            <span>
              Registration of <span className="font-mono text-ink">{d.domain}</span>
              {known ? (
                <>
                  {": "}
                  <span className={cn(days <= CRITICAL_DAYS ? "font-medium text-danger" : days <= list.warn_days && "font-medium text-warn")}>{expiryText(days)}</span> ({formatDateTime(d.expires_at!)})
                </>
              ) : (
                <>: expiry unknown{!list.enabled ? " (the domain expiry check is off)" : d.note ? ` (${d.note})` : ""}</>
              )}
            </span>
          </li>
        );
      })}
    </ul>
  );
}

function NeedsSettingsWrite() {
  const listPath = useListPath();
  return (
    <EmptyState
      icon={<Lock />}
      title="Only administrators can manage the admin host"
      description="Serving the admin UI through nginx needs the settings:write permission."
      action={
        <Button asChild variant="secondary">
          <Link to={listPath("/hosts")}>Back to hosts</Link>
        </Button>
      }
    />
  );
}

/** Kind picker of /hosts/new without a valid ?kind=. */
function KindPicker() {
  const can = useCan();
  const instancePath = useInstancePath();
  const hosts = useHosts();
  const adminExists = hosts.data?.some((h) => h.kind === "admin") ?? false;
  const shown = kinds.filter(
    (k) => k !== "admin" || can("settings:write", "host", "*"),
  );
  return (
    <>
      <PageHeader
        title="Add host"
        description="What should nginx do with the requests?"
      />
      <ul className="grid gap-3 sm:grid-cols-2">
        {shown.map((k) => {
          const { label, icon: Icon, description } = kindMeta[k];
          const blocked = k === "admin" && adminExists;
          const body = (
            <>
              <span className="grid size-9 shrink-0 place-items-center rounded-lg bg-accent-soft text-accent">
                <Icon className="size-4.5" aria-hidden />
              </span>
              <span className="min-w-0">
                <span className="block text-[15px] font-medium">
                  {k === "dead" ? "404 host" : label}
                </span>
                <span className="mt-0.5 block text-[13px] text-muted">
                  {blocked
                    ? "There is already an admin host. There can be only one; edit it in the list."
                    : description}
                </span>
              </span>
            </>
          );
          const cls =
            "flex h-full items-start gap-3 rounded-xl border border-line bg-surface p-4 text-left";
          return (
            <li key={k}>
              {blocked ? (
                <div className={cn(cls, "opacity-60")} aria-disabled>
                  {body}
                </div>
              ) : (
                <Link
                  to={instancePath(`/hosts/new?kind=${k}`)}
                  className={cn(
                    cls,
                    "transition-colors hover:border-accent hover:bg-accent-soft/40",
                  )}
                >
                  {body}
                </Link>
              )}
            </li>
          );
        })}
      </ul>
    </>
  );
}

const newTitle: Record<Kind, string> = {
  proxy: "New proxy host",
  redirect: "New redirect host",
  stream: "New stream host",
  dead: "New 404 host",
  site: "New static site host",
  app: "New app host",
  admin: "New admin host",
  status: "New status page host",
  honeypot: "New honeypot host",
};

/**
 * siteId (?site=) preselects the site of a new site host (the "Add host" link of a site page), appId (?app=) the app
 * of a new app host (the "Create host for this app" link of an app page); previews (?previews=1, the "Create preview host" link of a Git tab) starts a preview host.
 */
function NewHost({
  kind,
  siteId,
  appId,
  previews,
}: {
  kind: Kind;
  siteId?: string;
  appId?: string;
  previews?: boolean;
}) {
  const can = useCan();
  const meta = kindMeta[kind];
  return (
    <>
      <BackLink />
      <PageHeader title={newTitle[kind]} description={meta.description} />
      {kind === "admin" && !can("settings:write", "host", "*") ? (
        <NeedsSettingsWrite />
      ) : (
        <HostForm
          key={kind}
          kind={kind}
          siteId={siteId}
          appId={appId}
          previews={previews}
        />
      )}
    </>
  );
}

function EditHost({ id }: { id: string }) {
  const host = useHost(id);
  const can = useCan();
  const listPath = useListPath();
  if (host.error instanceof ApiError && host.error.status === 404) {
    return (
      <>
        <BackLink />
        <EmptyState
          icon={<SearchX />}
          title="Host not found"
          description="It may have been deleted. The hosts list shows all hosts."
          action={
            <Button asChild variant="secondary">
              <Link to={listPath("/hosts")}>Back to hosts</Link>
            </Button>
          }
        />
      </>
    );
  }
  return (
    <>
      <BackLink />
      <QueryState query={host}>
        {(h) => {
          const kind = isKind(h.kind) ? h.kind : "proxy";
          const meta = kindMeta[kind];
          return (
            <>
              <PageHeader
                title={h.name}
                description={meta.description}
                actions={
                  <>
                    {(kind === "proxy" || kind === "redirect" || kind === "dead" || kind === "stream") && can("config:export", "*") && (
                      <ExportYamlButton host={h} />
                    )}
                    <Badge tone="accent">{meta.label}</Badge>
                    {!h.enabled && (
                      <Badge tone="neutral" dot>
                        Disabled
                      </Badge>
                    )}
                  </>
                }
              />
              <div className="-mt-2 mb-5 space-y-2">
                <HostDomainLinks host={h} />
                <HostLinks host={h} />
              </div>
              {kind !== "stream" && can("hosts:read", "host", h.id) && <DomainExpiryLine hostId={h.id} />}
              {kind === "admin" && !can("settings:write", "host", "*") ? (
                <NeedsSettingsWrite />
              ) : (
                <HostForm key={h.id} host={h} kind={kind} />
              )}
              {(kind === "proxy" || kind === "stream") &&
                can("uptime:read", "host", h.id) && (
                  <div className="mt-6">
                    <HostUptimeSection hostId={h.id} />
                  </div>
                )}
            </>
          );
        }}
      </QueryState>
    </>
  );
}

/** /hosts/new (kind picker, then the form of ?kind=, with ?site= for a site host or ?app= for an app host) and /hosts/:id. */
export function HostEditPage() {
  const { id } = useParams();
  const [params] = useSearchParams();
  if (id) return <EditHost id={id} />;
  const kind = params.get("kind");
  return isKind(kind) ? (
    <NewHost
      kind={kind}
      siteId={params.get("site") ?? undefined}
      appId={params.get("app") ?? undefined}
      previews={params.get("previews") === "1"}
    />
  ) : (
    <KindPicker />
  );
}
