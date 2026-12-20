import { RotateCw, ShieldCheck } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link } from "react-router";
import { qk } from "../../api/keys";
import type { components } from "../../api/schema";
import { EmptyState } from "../../components/EmptyState";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { Select } from "../../components/ui/select";
import { SkeletonRows } from "../../components/ui/skeleton";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { formatDateTime, formatRelative } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider, listPath as listPathOf, useInstance, useListPath, type InstanceRef } from "../fleet/instance";
import { useFleetInstances, useLivePages, type Tagged } from "../fleet/lists";
import { useReadOnlyInstances } from "../fleet/listUtil";
import { skipText, useCrowdSecDecisions, type DecisionScope, type DecisionType } from "../settings/crowdsec";
import { AllowButton } from "./AllowDialog";
import { machineHint, RemoveDecisionButton, useMachineLogin } from "./RemoveDecision";

type Decision = components["schemas"]["CrowdsecDecisionBody"];

const scopes = [
  { value: "all", label: "All scopes" },
  { value: "ip", label: "Addresses" },
  { value: "range", label: "Ranges" },
  { value: "other", label: "Other scopes" },
];

const types = [
  { value: "all", label: "All types" },
  { value: "ban", label: "Ban" },
  { value: "captcha", label: "Captcha" },
  { value: "other", label: "Other types" },
];

/** Address and range decisions can be allowed; other scopes (country, AS) name no address. */
const allowable = (d: Decision) => ["ip", "range"].includes(d.scope.toLowerCase());

/** Remove and Allow of one decision; rights follow the row's instance (surrounding provider). */
function DecisionActions({ d }: { d: Decision }) {
  const can = useCan();
  return (
    <span className="inline-flex gap-2">
      {can("settings:write", "*") && allowable(d) && <AllowButton cidr={d.value} />}
      <RemoveDecisionButton id={d.id} value={d.value} />
    </span>
  );
}

function DecisionsTable({ rows, showInstance, readOnly }: { rows: Tagged<Decision>[]; showInstance: boolean; readOnly: Set<string> }) {
  const can = useCan();
  const actions = can("scanner:write", "*") || can("settings:write", "*");
  if (rows.length === 0) {
    return <p className="rounded-xl border border-dashed border-line px-4 py-6 text-center text-sm text-muted">No decisions match.</p>;
  }
  return (
    <Table>
      <THead>
        <tr>
          <TH>Value</TH>
          {showInstance && <TH>Instance</TH>}
          <TH>Type</TH>
          <TH className="hidden sm:table-cell">Scope</TH>
          <TH className="hidden md:table-cell">Origin</TH>
          <TH className="hidden lg:table-cell">Scenario</TH>
          <TH>Expires</TH>
          <TH>Applied</TH>
          {actions && (
            <TH>
              <span className="sr-only">Actions</span>
            </TH>
          )}
        </tr>
      </THead>
      <TBody>
        {rows.map((d) => (
          <TR key={`${d._instance ?? "local"}:${d.id}`}>
            <TD className="max-w-56 font-mono text-[13px]">
              <span className="block truncate" title={d.value}>
                {d.value}
              </span>
            </TD>
            {showInstance && (
              <TD className="max-w-32">
                <span className="block truncate text-[13px]">{d._instanceName}</span>
              </TD>
            )}
            <TD className="text-[13px]">
              <Badge tone={d.type === "captcha" ? "warn" : "neutral"}>{d.type}</Badge>
            </TD>
            <TD className="hidden text-[13px] sm:table-cell">{d.scope}</TD>
            <TD className="hidden text-[13px] md:table-cell">{d.origin}</TD>
            <TD className="hidden max-w-56 text-[13px] lg:table-cell">
              <span className="block truncate" title={d.scenario}>
                {d.scenario}
              </span>
            </TD>
            <TD className="text-[13px] whitespace-nowrap" title={formatDateTime(d.until)}>
              {formatRelative(d.until)}
            </TD>
            <TD className="text-[13px]">{d.applied ? "yes" : d.skip_reason ? `no: ${skipText[d.skip_reason] ?? d.skip_reason}` : "no"}</TD>
            {actions && (
              <TD className="text-right whitespace-nowrap">
                {!readOnly.has(d._instance ?? "local") && (
                  <InstanceProvider value={d._instance}>
                    <DecisionActions d={d} />
                  </InstanceProvider>
                )}
              </TD>
            )}
          </TR>
        ))}
      </TBody>
    </Table>
  );
}

function Failed({ error, retry, pending }: { error: Error; retry: () => void; pending: boolean }) {
  return (
    <div className="space-y-3">
      <ProblemAlert problem={toProblem(error)} />
      <Button variant="secondary" size="sm" onClick={retry} pending={pending}>
        <RotateCw aria-hidden />
        Try again
      </Button>
    </div>
  );
}

type Filter = { ip: string; scope: DecisionScope; type: DecisionType };

/** Links to Settings → CrowdSec of each instance. */
function OffLinks({ off }: { off: { ref: InstanceRef; name: string }[] }) {
  return (
    <>
      {off.map((i, n) => (
        <span key={i.ref ?? "local"}>
          {n > 0 && ", "}
          <Link to={listPathOf(i.ref, "/settings#crowdsec")} className="font-medium text-accent hover:underline">
            {i.name}
          </Link>
        </span>
      ))}
    </>
  );
}

/** Decisions of the current instance, 200 per page with Previous / Next. */
function InstanceDecisions({ f, footer }: { f: Filter; footer: ReactNode }) {
  const inst = useInstance();
  const listPath = useListPath();
  // cursors of the pages before the current one; the last entry is the current page's cursor
  const [cursors, setCursors] = useState<string[]>([""]);
  const cursor = cursors[cursors.length - 1];
  const q = useCrowdSecDecisions(f.ip, f.scope, f.type, cursor);
  const canWrite = useCan()("scanner:write", "*");
  const machine = useMachineLogin();
  return (
    <>
      {canWrite && machine === false && (
        <p role="note" className="text-[13px] text-muted">
          Removing a CrowdSec block needs the machine login.{" "}
          <Link to={listPath("/settings#crowdsec")} className="font-medium text-accent hover:underline">
            {machineHint}
          </Link>
        </p>
      )}
      {q.isPending ? (
        <SkeletonRows rows={4} />
      ) : q.isError ? (
        <Failed error={q.error} retry={() => q.refetch()} pending={q.isFetching} />
      ) : (
        <DecisionsTable rows={(q.data?.decisions ?? []).map((d) => ({ ...d, _instance: inst, _instanceName: "" }))} showInstance={false} readOnly={new Set()} />
      )}
      <div className="flex flex-wrap items-center gap-2 text-[13px] text-muted">
        {cursors.length > 1 && (
          <Button variant="secondary" size="sm" onClick={() => setCursors((c) => c.slice(0, -1))}>
            Previous page
          </Button>
        )}
        {q.data?.next_cursor && (
          <Button variant="secondary" size="sm" onClick={() => setCursors((c) => [...c, q.data.next_cursor])}>
            Next page
          </Button>
        )}
        {footer}
      </div>
    </>
  );
}

/** Decisions of every instance (live), newest first per instance, 200 per instance and page with "Load more". */
function AllDecisions({ f }: { f: Filter }) {
  const query: Record<string, string> = { limit: "200", ...(f.ip && { ip: f.ip }), ...(f.scope && { scope: f.scope }), ...(f.type && { type: f.type }) };
  const live = useLivePages<Decision>("list-crowdsec-decisions", query, (b) => (b as { decisions?: Decision[] | null }).decisions ?? [], (d) => d.id, {
    key: [...qk.crowdsecDecisions(f.ip), f.scope, f.type, "all"],
  });
  const readOnly = useReadOnlyInstances(live.instances);
  const q = live.query;
  return (
    <>
      <InstanceBanners instances={live.instances} what="CrowdSec decisions" />
      {q.isPending ? (
        <SkeletonRows rows={4} />
      ) : q.isError && !q.data ? (
        <Failed error={q.error} retry={() => q.refetch()} pending={q.isFetching} />
      ) : (
        <DecisionsTable rows={live.items} showInstance readOnly={readOnly} />
      )}
      <div className="flex flex-wrap items-center gap-2 text-[13px] text-muted">
        {live.hasMore && (
          <Button variant="secondary" size="sm" onClick={live.loadMore} pending={live.loadingMore}>
            Load more
          </Button>
        )}
        <span>
          Decisions of the last sync of each instance, newest first. Only applied decisions block or ask for a captcha.
        </span>
      </div>
      {q.isFetchNextPageError && <ProblemAlert problem={toProblem(q.error)} />}
    </>
  );
}

/**
 * Tab "CrowdSec" of Blocked IPs: the decisions of the last sync, filtered by address, scope and type. One instance:
 * its decisions, 200 per page; all (a controller with All selected): the decisions of every instance merged.
 */
export function CrowdSecTab({
  on,
  all,
  off,
  allOff,
}: {
  on: boolean;
  all: boolean;
  /** All: the instances with CrowdSec off (undefined = not loaded yet). */
  off?: { ref: InstanceRef; name: string }[];
  /** All: every instance that answered has CrowdSec off. */
  allOff?: boolean;
}) {
  const listPath = useListPath();
  const fleet = useFleetInstances();
  const [ipInput, setIpInput] = useState("");
  const [f, setF] = useState<Filter>({ ip: "", scope: "", type: "" });
  const merged = all && fleet.isController;

  if (merged && allOff) {
    return (
      <EmptyState
        icon={<ShieldCheck />}
        title="CrowdSec is off on every instance"
        description={
          <>
            Connect an instance to a CrowdSec Local API in its Settings → CrowdSec to block the addresses it bans:{" "}
            <OffLinks off={off ?? []} />.
          </>
        }
      />
    );
  }
  if (!on && !merged) {
    return (
      <EmptyState
        icon={<ShieldCheck />}
        title="CrowdSec is off"
        description={
          <>
            Connect npme to a CrowdSec Local API in{" "}
            <Link to={listPath("/settings#crowdsec")} className="font-medium text-accent hover:underline">
              Settings → CrowdSec
            </Link>{" "}
            to block the addresses it bans.
          </>
        }
      />
    );
  }
  // A new filter starts at the first page (the key of the list below).
  const listKey = `${f.ip}|${f.scope}|${f.type}`;
  return (
    <div className="space-y-4">
      <form
        className="flex flex-wrap gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          setF((x) => ({ ...x, ip: ipInput.trim() }));
        }}
      >
        <Input
          mono
          placeholder="Address, for example 203.0.113.9"
          aria-label="Address filter"
          value={ipInput}
          onChange={(e) => setIpInput(e.target.value)}
          className="max-w-xs"
        />
        <Button type="submit" variant="secondary">
          Filter
        </Button>
        <Select
          value={f.scope || "all"}
          onValueChange={(v) => setF((x) => ({ ...x, scope: v === "all" ? "" : (v as DecisionScope) }))}
          options={scopes}
          className="w-40"
        />
        <Select
          value={f.type || "all"}
          onValueChange={(v) => setF((x) => ({ ...x, type: v === "all" ? "" : (v as DecisionType) }))}
          options={types}
          className="w-40"
        />
      </form>
      {merged && off && off.length > 0 && (
        <p role="note" className="text-[13px] text-muted">
          CrowdSec is off on {off.map((i) => i.name).join(", ")}, so {off.length === 1 ? "it has" : "they have"} no decisions. Turn it on in Settings → CrowdSec:{" "}
          <OffLinks off={off} />.
        </p>
      )}
      {merged ? (
        <AllDecisions key={listKey} f={f} />
      ) : (
        <InstanceDecisions key={listKey} f={f} footer={<span>Decisions of the last sync, newest first. Only applied decisions block or ask for a captcha.</span>} />
      )}
    </div>
  );
}
