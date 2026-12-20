import { ArrowLeft, Lock, SearchX } from "lucide-react";
import { Link, useNavigate, useParams } from "react-router";
import { ApiError } from "../../api/client";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { QueryState } from "../../components/QueryState";
import { Button } from "../../components/ui/button";
import { toast } from "../../components/ui/toast";
import { useCan } from "../auth/useMe";
import { useInstancePath, useListPath } from "../fleet/instance";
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

/** Shown instead of the form without uptime:write (the server would answer 403 missing_scope). */
function NeedsWrite({ back }: { back: string }) {
  return (
    <EmptyState
      icon={<Lock />}
      title="Read only"
      description="Adding and changing monitors needs the uptime:write permission."
      action={
        <Button asChild variant="secondary">
          <Link to={back}>Back</Link>
        </Button>
      }
    />
  );
}

/** Hosts for the host select and the ICMP state for the ping note. */
function useFormData() {
  const can = useCan();
  const hosts = useHosts(can("hosts:read"));
  const settings = useUptimeSettings(can("uptime:read", "*"));
  return { hosts: hosts.data ?? null, icmpAvailable: settings.data?.icmp_available };
}

function EditMonitor({ id }: { id: string }) {
  const navigate = useNavigate();
  const can = useCan();
  const instancePath = useInstancePath();
  const listPath = useListPath();
  const monitor = useMonitor(id);
  const { hosts, icmpAvailable } = useFormData();
  const back = instancePath(`/uptime/monitors/${id}`);
  if (monitor.error instanceof ApiError && monitor.error.status === 404) {
    return (
      <>
        <BackLink to={listPath("/uptime")} label="Uptime" />
        <EmptyState
          icon={<SearchX />}
          title="Monitor not found"
          description="It may have been deleted, or its host was deleted. The uptime page shows all monitors."
          action={
            <Button asChild variant="secondary">
              <Link to={listPath("/uptime")}>Back to uptime</Link>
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
        {(m: Monitor) =>
          // A monitor of a host follows the grants of the host; one without host needs the scope on all hosts.
          !(m.host_id ? can("uptime:write", "host", m.host_id) : can("uptime:write", "*")) ? (
            <NeedsWrite back={back} />
          ) : (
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
                  navigate(instancePath(`/uptime/monitors/${saved.id}`));
                }}
              />
            </>
          )
        }
      </QueryState>
    </>
  );
}

function NewMonitor() {
  const navigate = useNavigate();
  const can = useCan();
  const instancePath = useInstancePath();
  const listPath = useListPath();
  const { hosts, icmpAvailable } = useFormData();
  return (
    <>
      <BackLink to={listPath("/uptime")} label="Uptime" />
      <PageHeader title="New monitor" description={description} />
      {can("uptime:write", "*") ? (
        <MonitorForm
          hosts={hosts}
          hostName={null}
          icmpAvailable={icmpAvailable}
          cancelTo={listPath("/uptime")}
          onSaved={(saved) => {
            toast({ title: "Monitor created", description: saved.name });
            navigate(instancePath(`/uptime/monitors/${saved.id}`));
          }}
        />
      ) : (
        <NeedsWrite back={listPath("/uptime")} />
      )}
    </>
  );
}

/** /uptime/monitors/new and /uptime/monitors/:id/edit; read-only users see a note instead of the form. */
export function MonitorEditPage() {
  const { id } = useParams();
  return id ? <EditMonitor id={id} /> : <NewMonitor />;
}
