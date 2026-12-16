import { useQuery } from "@tanstack/react-query";
import { ExternalLink } from "lucide-react";
import type { ReactNode } from "react";
import { api, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { PageHeader } from "../../components/PageHeader";
import { QueryState } from "../../components/QueryState";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Skeleton } from "../../components/ui/skeleton";
import { useCan } from "../auth/useMe";
import { AnalyticsSettingsForm } from "./AnalyticsSettingsForm";
import { NginxConfigViewer } from "./NginxConfigViewer";
import { NginxStatusCard } from "./NginxStatusCard";

const readme = "https://github.com/niclas3332/nginx-proxy-manager-extended";

function OutLink({ href, children }: { href: string; children: ReactNode }) {
  return (
    <a href={href} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 text-accent hover:underline">
      {children}
      <ExternalLink className="size-3.5" aria-hidden />
      <span className="sr-only"> (opens in a new tab)</span>
    </a>
  );
}

function About() {
  const version = useQuery({
    queryKey: qk.version,
    queryFn: async () => unwrap(await api.GET("/api/v1/system/version")),
    staleTime: Infinity,
  });
  return (
    <Card>
      <CardHeader title="About" />
      <CardContent className="space-y-4">
        <QueryState query={version} loading={<Skeleton className="h-5 w-56" />}>
          {(v) => (
            <dl className="grid grid-cols-[6rem_1fr] gap-y-1.5 text-sm">
              <dt className="text-muted">Version</dt>
              <dd className="font-mono text-[13px]">{v.version}</dd>
              <dt className="text-muted">Commit</dt>
              <dd className="font-mono text-[13px] break-all">{v.commit}</dd>
            </dl>
          )}
        </QueryState>
        <ul className="space-y-3 text-sm">
          <li>
            <OutLink href="/api/docs">API docs</OutLink>
            <p className="text-[13px] text-muted">Every endpoint of the admin API; you can try them with your login.</p>
          </li>
          <li>
            <OutLink href={`${readme}#metrics`}>Metrics for Prometheus</OutLink>
            <p className="text-[13px] text-muted">How to scrape /metrics: requests, errors and certificate expiry per host.</p>
          </li>
          <li>
            <OutLink href={`${readme}#tracking-and-analytics`}>Tracking and analytics</OutLink>
            <p className="text-[13px] text-muted">What npme stores per request and how the privacy levels work, in detail.</p>
          </li>
        </ul>
      </CardContent>
    </Card>
  );
}

export function SettingsPage() {
  const can = useCan();
  return (
    <>
      <PageHeader title="Settings" description="Analytics privacy and retention, the state of nginx, and the version of this npme." />
      <div className="space-y-6">
        {can("analytics:read") && <AnalyticsSettingsForm />}
        {can("hosts:read") && <NginxStatusCard />}
        {can("hosts:snippets") && <NginxConfigViewer />}
        <About />
      </div>
    </>
  );
}
