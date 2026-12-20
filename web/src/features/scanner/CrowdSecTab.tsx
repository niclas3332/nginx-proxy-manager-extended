import { RotateCw, ShieldCheck } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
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
import { useListPath } from "../fleet/instance";
import { skipText, useCrowdSecDecisions, type DecisionScope, type DecisionType } from "../settings/crowdsec";
import { machineHint, RemoveDecisionButton, useMachineLogin } from "./RemoveDecision";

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

/** Tab "CrowdSec" of Blocked IPs: the decisions of the last sync, filtered by address, scope and type, 200 per page. */
export function CrowdSecTab({ on }: { on: boolean }) {
  const listPath = useListPath();
  const [ipInput, setIpInput] = useState("");
  const [ip, setIp] = useState("");
  const [scope, setScope] = useState<DecisionScope>("");
  const [type, setType] = useState<DecisionType>("");
  // cursors of the pages before the current one; the last entry is the current page's cursor
  const [cursors, setCursors] = useState<string[]>([""]);
  const cursor = cursors[cursors.length - 1];
  const q = useCrowdSecDecisions(ip, scope, type, cursor, on);
  const reset = () => setCursors([""]);
  const canWrite = useCan()("scanner:write", "*");
  const machine = useMachineLogin();

  if (!on) {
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
  const list = q.data?.decisions ?? [];
  return (
    <div className="space-y-4">
      <form
        className="flex flex-wrap gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          setIp(ipInput.trim());
          reset();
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
          value={scope || "all"}
          onValueChange={(v) => {
            setScope(v === "all" ? "" : (v as DecisionScope));
            reset();
          }}
          options={scopes}
          className="w-40"
        />
        <Select
          value={type || "all"}
          onValueChange={(v) => {
            setType(v === "all" ? "" : (v as DecisionType));
            reset();
          }}
          options={types}
          className="w-40"
        />
      </form>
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
        <div className="space-y-3">
          <ProblemAlert problem={toProblem(q.error)} />
          <Button variant="secondary" size="sm" onClick={() => q.refetch()} pending={q.isFetching}>
            <RotateCw aria-hidden />
            Try again
          </Button>
        </div>
      ) : list.length === 0 ? (
        <p className="rounded-xl border border-dashed border-line px-4 py-6 text-center text-sm text-muted">No decisions match.</p>
      ) : (
        <Table>
          <THead>
            <tr>
              <TH>Value</TH>
              <TH>Type</TH>
              <TH className="hidden sm:table-cell">Scope</TH>
              <TH className="hidden md:table-cell">Origin</TH>
              <TH className="hidden lg:table-cell">Scenario</TH>
              <TH>Expires</TH>
              <TH>Applied</TH>
              {canWrite && (
                <TH>
                  <span className="sr-only">Actions</span>
                </TH>
              )}
            </tr>
          </THead>
          <TBody>
            {list.map((d) => (
              <TR key={d.id}>
                <TD className="max-w-56 font-mono text-[13px]">
                  <span className="block truncate" title={d.value}>
                    {d.value}
                  </span>
                </TD>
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
                {canWrite && (
                  <TD className="text-right">
                    <RemoveDecisionButton id={d.id} value={d.value} />
                  </TD>
                )}
              </TR>
            ))}
          </TBody>
        </Table>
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
        <span>Decisions of the last sync, newest first. Only applied decisions block or ask for a captcha.</span>
      </div>
    </div>
  );
}
