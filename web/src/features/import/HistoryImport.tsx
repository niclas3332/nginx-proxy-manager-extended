import { useMemo, useState } from "react";
import { Link } from "react-router";
import type { Problem } from "../../api/client";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { Select } from "../../components/ui/select";
import { DataTableRows, DataTableToolbar, NoMatch, SortTH, useDataTable } from "../../components/ui/data-table";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { toast } from "../../components/ui/toast";
import { formatDateTime, formatNumber } from "../../lib/format";
import { problemCode, toProblem } from "../../lib/problem";
import { useInstance, useListPath } from "../fleet/instance";
import { useHosts } from "../hosts/api";
import {
  cancelAccesslogImport,
  openAccesslogImport,
  runAccesslogImport,
  useAccesslogImport,
  type AccesslogJob,
  type AccesslogSession,
} from "./api";

const skip = "skip";
const day = (iso: string) => new Date(iso).toISOString().slice(0, 10);
const dayBefore = (iso: string) => new Date(new Date(iso).getTime() - 24 * 3600 * 1000).toISOString().slice(0, 10);
/** The API's `to` is exclusive: the last selected day ends at the next midnight (UTC). */
const endOfDay = (d: string) => new Date(Date.parse(`${d}T00:00:00Z`) + 24 * 3600 * 1000).toISOString();

// ---------------------------------------------------------------- Step 1: URL

function UrlStep() {
  const inst = useInstance();
  const [url, setUrl] = useState("");
  const [pending, setPending] = useState(false);
  const [problem, setProblem] = useState<Problem | null>(null);
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setPending(true);
    setProblem(null);
    try {
      await openAccesslogImport(url.trim(), inst);
    } catch (err) {
      setProblem(toProblem(err));
    } finally {
      setPending(false);
    }
  };
  return (
    <Card>
      <CardHeader
        title="Accesslog-collector"
        description="npme reads the request history of an accesslog-collector through its API and adds it to the analytics. Only history before npme's own data starts is imported."
      />
      <CardContent>
        <form noValidate onSubmit={submit} className="space-y-4">
          <FormField label="Collector URL" required help="The address of the collector's API.">
            <Input mono type="url" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="http://collector.example.test:3200" autoComplete="off" disabled={pending} />
          </FormField>
          <ProblemAlert problem={problem} />
          <Button type="submit" disabled={!url.trim()} pending={pending}>
            Read collector
          </Button>
        </form>
      </CardContent>
    </Card>
  );
}

// ---------------------------------------------------------------- Step 2: mapping and range

function MappingStep({ session }: { session: AccesslogSession }) {
  const inst = useInstance();
  const hosts = useHosts();
  const hostOptions = useMemo(
    () => [{ value: skip, label: "Skip" }, ...(hosts.data ?? []).filter((h) => h.kind !== "stream").map((h) => ({ value: h.id, label: h.name }))],
    [hosts.data],
  );
  const [map, setMap] = useState<Record<string, string>>(() =>
    Object.fromEntries((session.hosts ?? []).map((h) => [h.host || h.server_name, h.suggested_host_id || skip])),
  );
  const keyOf = (h: { host: string; server_name: string }) => h.host || h.server_name;
  const table = useDataTable(session.hosts ?? [], {
    search: (h) => [h.host, h.server_name],
    filters: [{ key: "mapped", label: "Mapping", value: (h) => (map[keyOf(h)] === skip ? "skip" : "mapped"), options: [{ value: "mapped", label: "Imported" }, { value: "skip", label: "Skipped" }], kind: "chips" }],
    sorts: {
      host: (h) => h.host,
      server: (h) => h.server_name,
      requests: { value: (h) => h.requests, desc: true },
      first: { value: (h) => Date.parse(h.first_seen), desc: true },
      last: { value: (h) => Date.parse(h.last_seen), desc: true },
    },
  });
  const firstDay = day(session.from);
  const lastDay = dayBefore(session.to);
  const [from, setFrom] = useState(firstDay);
  const [to, setTo] = useState(lastDay);
  const [pending, setPending] = useState(false);
  const [problem, setProblem] = useState<Problem | null>(null);

  const mappings = Object.entries(map)
    .filter(([, id]) => id !== skip)
    .map(([source_host, host_id]) => ({ source_host, host_id }));
  const rangeError = from < firstDay ? `The first day is ${firstDay}.` : to > lastDay ? `The last day is ${lastDay}.` : from > to ? "The start date is after the end date." : undefined;

  const start = async () => {
    setPending(true);
    setProblem(null);
    try {
      await runAccesslogImport({ session_id: session.id, mappings, from: `${from}T00:00:00Z`, to: endOfDay(to) }, inst);
    } catch (e) {
      if (problemCode(e) === "import_session_missing") {
        toast({ tone: "danger", title: "The session has ended", description: "Sessions end after one hour. Read the collector again." });
        void cancelAccesslogImport(inst).catch(() => undefined);
      } else {
        setProblem(toProblem(e));
      }
    } finally {
      setPending(false);
    }
  };

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader
          title="Match the collector hosts"
          description={`Source: ${session.source}. Choose the npme host that receives the requests of each collector host. The session ends ${formatDateTime(session.expires_at)}.`}
        />
        <CardContent className="space-y-4">
          {(session.hosts ?? []).length > 5 && <DataTableToolbar table={table} label="Search collector hosts" placeholder="Search host or server name" />}
          {table.empty ? <NoMatch table={table} what="collector hosts" /> : (
          <div className="overflow-x-auto">
            <Table>
              <THead>
                <TR>
                  <SortTH table={table} sortKey="host">Collector host</SortTH>
                  <SortTH table={table} sortKey="server">Server name</SortTH>
                  <SortTH table={table} sortKey="requests" className="text-right">Requests</SortTH>
                  <SortTH table={table} sortKey="first">First seen</SortTH>
                  <SortTH table={table} sortKey="last">Last seen</SortTH>
                  <TH>npme host</TH>
                </TR>
              </THead>
              <TBody>
                <DataTableRows
                  table={table}
                  colSpan={6}
                  row={(h) => (
                  <TR key={h.host || h.server_name}>
                    <TD className="font-mono text-[13px] break-all">{h.host || "(none)"}</TD>
                    <TD className="break-all">{h.server_name}</TD>
                    <TD className="text-right tabular-nums">{formatNumber(h.requests)}</TD>
                    <TD className="whitespace-nowrap">{formatDateTime(h.first_seen)}</TD>
                    <TD className="whitespace-nowrap">{formatDateTime(h.last_seen)}</TD>
                    <TD className="min-w-44">
                      <Select
                        value={map[h.host || h.server_name]}
                        onValueChange={(v) => setMap((o) => ({ ...o, [h.host || h.server_name]: v }))}
                        options={hostOptions}
                        aria-label={`npme host for ${h.host || h.server_name}`}
                      />
                    </TD>
                  </TR>
                  )}
                />
              </TBody>
            </Table>
          </div>
          )}
          <p className="text-[13px] text-muted">
            Collector hosts set to Skip are not imported, and their requests on the imported days cannot be imported later: npme never imports a day
            twice.
          </p>
          {(session.notes ?? []).map((n, i) => (
            <p key={i} className="text-[13px] text-muted">
              {n}
            </p>
          ))}
        </CardContent>
      </Card>

      <Card>
        <CardHeader title="Time range" description="Whole UTC days, both included." />
        <CardContent className="space-y-4">
          <div className="grid gap-4 sm:max-w-lg sm:grid-cols-2">
            <FormField label="From" error={rangeError}>
              <Input type="date" value={from} min={firstDay} max={lastDay} onChange={(e) => setFrom(e.target.value)} />
            </FormField>
            <FormField label="To">
              <Input type="date" value={to} min={firstDay} max={lastDay} onChange={(e) => setTo(e.target.value)} />
            </FormField>
          </div>
          <p className="text-[13px]">
            Requests from {formatDateTime(session.native_start)} on are already counted by npme and are not imported.
          </p>
          <p className="text-[13px] text-muted">
            Days before the start date you choose here cannot be imported later for this source: npme remembers the end of each import and never imports
            earlier days again. The default start date is the first day of the collector&apos;s data.
          </p>
          <ProblemAlert problem={problem} />
          <div className="flex flex-wrap gap-2">
            <Button onClick={start} pending={pending} disabled={mappings.length === 0 || rangeError !== undefined}>
              Start import
            </Button>
            <Button variant="ghost" onClick={() => void cancelAccesslogImport(inst)} disabled={pending}>
              Discard
            </Button>
          </div>
          {mappings.length === 0 && <p className="text-[13px] text-muted">Choose an npme host for at least one collector host.</p>}
        </CardContent>
      </Card>
    </div>
  );
}

// ---------------------------------------------------------------- Step 3: job

const stateLabel: Record<AccesslogJob["state"], { label: string; tone: "accent" | "ok" | "danger" | "neutral" }> = {
  running: { label: "Running", tone: "accent" },
  done: { label: "Done", tone: "ok" },
  failed: { label: "Failed", tone: "danger" },
  cancelled: { label: "Cancelled", tone: "neutral" },
};

function JobStep({ job, onNew }: { job: AccesslogJob; onNew: () => void }) {
  const inst = useInstance();
  const listPath = useListPath();
  const [cancelling, setCancelling] = useState(false);
  const [problem, setProblem] = useState<Problem | null>(null);
  const pct = job.windows_total > 0 ? Math.round((job.windows_done / job.windows_total) * 100) : 0;
  const st = stateLabel[job.state];
  const cancel = async () => {
    setCancelling(true);
    try {
      await cancelAccesslogImport(inst);
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setCancelling(false);
    }
  };
  const stats: [string, number][] = [
    ["Queued", job.queued],
    ["Skipped", job.skipped],
    ["Unmapped", job.unmapped],
    ["Windows imported before", job.already_imported],
    ["Days closed", job.days_closed],
  ];
  return (
    <Card>
      <CardHeader title="History import" actions={<Badge tone={st.tone} dot>{st.label}</Badge>} />
      <CardContent className="space-y-4">
        <div>
          <div
            role="progressbar"
            aria-valuemin={0}
            aria-valuemax={job.windows_total}
            aria-valuenow={job.windows_done}
            aria-label="Import progress"
            className="h-2 overflow-hidden rounded-full bg-raised"
          >
            <div className="h-full bg-accent transition-[width]" style={{ width: `${pct}%` }} />
          </div>
          <p className="mt-1.5 text-[13px] text-muted tabular-nums">
            {formatNumber(job.windows_done)} of {formatNumber(job.windows_total)} windows ({pct}%)
          </p>
        </div>
        <dl className="grid grid-cols-2 gap-3 sm:grid-cols-5">
          {stats.map(([k, n]) => (
            <div key={k}>
              <dt className="text-[13px] text-muted">{k}</dt>
              <dd className="text-lg font-semibold tabular-nums">{formatNumber(n)}</dd>
            </div>
          ))}
        </dl>
        {job.error && <ProblemAlert problem={{ status: 500, code: "accesslog_import_failed", detail: job.error }} />}
        <ProblemAlert problem={problem} />
        <div className="flex flex-wrap items-center gap-2">
          {job.state === "running" ? (
            <Button variant="secondary" onClick={cancel} pending={cancelling}>
              Cancel import
            </Button>
          ) : (
            <>
              {job.state === "done" && (
                <Button asChild>
                  <Link to={listPath("/analytics")}>Open analytics</Link>
                </Button>
              )}
              <Button variant="secondary" onClick={onNew}>
                Import more
              </Button>
            </>
          )}
        </div>
      </CardContent>
    </Card>
  );
}

/** Tab "Access log history": URL, host mapping and range, then a job with progress. */
export function HistoryImport() {
  const q = useAccesslogImport();
  // After a finished job, "Import more" shows the first step again until the next job starts.
  const [dismissed, setDismissed] = useState<string | null>(null);
  return (
    <QueryState query={q} isEmpty={() => false}>
      {(d) => {
        if (d.job && d.job.state === "running") return <JobStep job={d.job} onNew={() => undefined} />;
        if (d.session) return <MappingStep key={d.session.id} session={d.session} />;
        if (d.job && dismissed !== d.job.started_at) return <JobStep job={d.job} onNew={() => setDismissed(d.job!.started_at)} />;
        return <UrlStep />;
      }}
    </QueryState>
  );
}
