// "Also delete the DNS records npme created for this host" in the host delete dialog: lists the host's records on every
// instance with zones used for DNS management and deletes them after the host (only records with the host's marker;
// tunnel records and records npme did not create are never touched).
import { useId, useMemo, useState } from "react";
import { Checkbox } from "../../components/ui/checkbox";
import { toast } from "../../components/ui/toast";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { deleteHostDNSRecords, useDNSRecords, useDNSZones } from "../dns/api";

/** node goes into the delete dialog, run is called after the host was deleted (never throws). */
export function useHostDNSCleanup(hostId: string | undefined) {
  const can = useCan();
  const allowed = can("certs:delete", "*") && hostId !== undefined;
  const zonesQ = useDNSZones({ selection: "all", enabled: allowed });
  const recsQ = useDNSRecords({ selection: "all", enabled: allowed });
  const [off, setOff] = useState<string | null>(null);
  const on = hostId !== undefined && off !== hostId;
  const id = useId();

  const mine = useMemo(() => {
    const seen = new Map<string, string>();
    for (const p of recsQ.query.data ?? []) for (const r of p.records ?? []) if (hostId && r.host_id === hostId) seen.set(`${r.zone_id}|${r.id}`, `${r.type} ${r.name}`);
    return [...seen.values()];
  }, [recsQ.query.data, hostId]);
  const refs = (zonesQ.query.data ?? []).filter((p) => (p.zones ?? []).length > 0).map((p) => p._instance);

  const node =
    allowed && mine.length > 0 ? (
      <div className="mb-3 flex items-start gap-2 text-sm">
        <Checkbox id={id} checked={on} onCheckedChange={(v) => setOff(v === true ? null : (hostId ?? null))} className="mt-0.5" />
        <label htmlFor={id}>
          Also delete the {mine.length === 1 ? "DNS record" : `${mine.length} DNS records`} npme created for this host
          <span className="mt-0.5 block font-mono text-xs text-muted">{mine.slice(0, 5).join(", ") + (mine.length > 5 ? ` +${mine.length - 5}` : "")}</span>
        </label>
      </div>
    ) : null;

  const run = async () => {
    if (!allowed || !on || !hostId || mine.length === 0) return;
    let n = 0;
    const errors: string[] = [];
    await Promise.all(
      refs.map(async (ref) => {
        try {
          n += (await deleteHostDNSRecords(ref, hostId)).length;
        } catch (e) {
          const p = toProblem(e);
          errors.push([p.detail, p.hint].filter(Boolean).join(" "));
        }
      }),
    );
    if (n > 0) toast({ title: n === 1 ? "DNS record deleted" : `${n} DNS records deleted` });
    if (errors.length > 0) toast({ title: "DNS records not deleted", description: errors.join(" "), tone: "danger" });
  };
  return { node, run };
}
