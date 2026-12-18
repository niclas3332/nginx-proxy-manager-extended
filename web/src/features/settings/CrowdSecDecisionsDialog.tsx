import { useState } from "react";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Dialog, DialogContent, DialogTrigger } from "../../components/ui/dialog";
import { Input } from "../../components/ui/input";
import { Skeleton } from "../../components/ui/skeleton";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { formatDateTime } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { skipText, useCrowdSecDecisions } from "./crowdsec";

function Decisions({ ip }: { ip: string }) {
  const q = useCrowdSecDecisions(ip);
  if (q.isPending) return <Skeleton className="h-24" />;
  if (q.isError) return <ProblemAlert problem={toProblem(q.error)} />;
  const list = q.data.decisions ?? [];
  if (list.length === 0) return <p className="text-sm text-muted">No decisions.</p>;
  return (
    <div className="space-y-2">
      <div className="max-h-96 overflow-auto">
        <Table>
          <THead>
            <tr>
              <TH>Value</TH>
              <TH>Scope</TH>
              <TH>Origin</TH>
              <TH>Scenario</TH>
              <TH>Until</TH>
              <TH>Applied</TH>
            </tr>
          </THead>
          <TBody>
            {list.map((d) => (
              <TR key={d.id}>
                <TD className="font-mono text-[13px]">{d.value}</TD>
                <TD>{d.scope}</TD>
                <TD>{d.origin}</TD>
                <TD className="max-w-48 truncate" title={d.scenario}>
                  {d.scenario}
                </TD>
                <TD className="text-[13px]">{formatDateTime(d.until)}</TD>
                <TD className="text-[13px]">{d.applied ? "yes" : d.skip_reason ? `no: ${skipText[d.skip_reason] ?? d.skip_reason}` : "no"}</TD>
              </TR>
            ))}
          </TBody>
        </Table>
      </div>
      {q.data.truncated && <p className="text-[13px] text-muted">More decisions match. Filter by address to narrow the list.</p>}
    </div>
  );
}

/** Current CrowdSec decisions with an address filter. */
export function CrowdSecDecisionsDialog() {
  const [ip, setIp] = useState("");
  const [applied, setApplied] = useState("");
  return (
    <Dialog>
      <DialogTrigger asChild>
        <Button variant="secondary">Decisions</Button>
      </DialogTrigger>
      <DialogContent title="CrowdSec decisions" description="Decisions of the CrowdSec Local API, newest first. Only bans of addresses and ranges block requests." className="max-w-4xl">
        <form
          className="mb-4 flex gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            setApplied(ip.trim());
          }}
        >
          <Input mono placeholder="Filter by address, for example 203.0.113.9" aria-label="Address filter" value={ip} onChange={(e) => setIp(e.target.value)} className="max-w-sm" />
          <Button type="submit" variant="secondary">
            Filter
          </Button>
        </form>
        <Decisions ip={applied} />
      </DialogContent>
    </Dialog>
  );
}
