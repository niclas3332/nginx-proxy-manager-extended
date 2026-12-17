import { ArrowLeft, SearchX } from "lucide-react";
import { Link, useNavigate, useParams } from "react-router";
import { ApiError } from "../../api/client";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { QueryState } from "../../components/QueryState";
import { Button } from "../../components/ui/button";
import { toast } from "../../components/ui/toast";
import { useCan } from "../auth/useMe";
import { useHosts } from "../hosts/api";
import { useMonitor, useUptimeSettings } from "./api";
import type { Monitor } from "./model";
import { MonitorForm } from "./MonitorForm";

function BackLink({ to, label }: { to: string; label: string }) {
  return (
    <Link to={to} className="mb-3 inline-flex items-center gap-1.5 rounded text-sm text-muted hover:text-ink">
      <ArrowLeft className="size-4" aria-hidden />
      {label}
    </Link>
  );
}

const description = "A monitor runs a check on a schedule. After the set number of failed checks in a row it is down and an incident opens.";

/** Hosts for the host select and the ICMP state for the ping note. */
function useFormData() {
  const can = useCan();
  const hosts = useHosts(can("hosts:read"));
  const settings = useUptimeSettings(can("uptime:read"));
  return { hosts: hosts.data ?? null, icmpAvailable: settings.data?.icmp_available };
}

function EditMonitor({ id }: { id: string }) {
  const navigate = useNavigate();
  const monitor = useMonitor(id);
  const { hosts, icmpAvailable } = useFormData();
  const back = `/uptime/monitors/${id}`;
  if (monitor.error instanceof ApiError && monitor.error.status === 404) {
    return (
      <>
        <BackLink to="/uptime" label="Uptime" />
        <EmptyState
          icon={<SearchX />}
          title="Monitor not found"
          description="It may have been deleted, or its host was deleted. The uptime page shows all monitors."
          action={
            <Button asChild variant="secondary">
              <Link to="/uptime">Back to uptime</Link>
            </Button>
          }
        />
      </>
    );
  }
  return (
    <>
      <BackLink to={back} label="Monitor" />
      <QueryState query={monitor}>
        {(m: Monitor) => (
          <>
            <PageHeader title={`Edit ${m.name}`} description={description} />
            <MonitorForm
              key={m.id}
              monitor={m}
              hosts={hosts}
              hostName={m.host_id ? (hosts?.find((h) => h.id === m.host_id)?.name ?? null) : null}
              icmpAvailable={icmpAvailable}
              cancelTo={back}
              onSaved={(saved) => {
                toast({ title: "Monitor saved", description: saved.name });
                navigate(`/uptime/monitors/${saved.id}`);
              }}
            />
          </>
        )}
      </QueryState>
    </>
  );
}

/** /uptime/monitors/new and /uptime/monitors/:id/edit. */
export function MonitorEditPage() {
  const { id } = useParams();
  const navigate = useNavigate();
  const { hosts, icmpAvailable } = useFormData();
  if (id) return <EditMonitor id={id} />;
  return (
    <>
      <BackLink to="/uptime" label="Uptime" />
      <PageHeader title="New monitor" description={description} />
      <MonitorForm
        hosts={hosts}
        hostName={null}
        icmpAvailable={icmpAvailable}
        cancelTo="/uptime"
        onSaved={(saved) => {
          toast({ title: "Monitor created", description: saved.name });
          navigate(`/uptime/monitors/${saved.id}`);
        }}
      />
    </>
  );
}
