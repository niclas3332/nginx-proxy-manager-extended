// The Cloudflare credentials of every instance with their "Use for DNS management" switch, on the DNS page itself
// (no detour to the credentials page), plus "Add Cloudflare credential" that switches the new one on at once.
import { CircleAlert, Plus } from "lucide-react";
import { useState } from "react";
import { Button } from "../../components/ui/button";
import { Switch } from "../../components/ui/switch";
import { toast } from "../../components/ui/toast";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { DNSCredentialDialog } from "../dns-credentials/DNSCredentialDialog";
import { dnsCredentialsQuery, type DNSCredential } from "../dns-credentials/api";
import { InstanceProvider, type InstanceRef } from "../fleet/instance";
import { rowKey, selectionRef, useFleetInstances, useMergedList, useSelection, type Tagged } from "../fleet/lists";
import { useSetDNSManagement, type DNSCredentialState } from "./api";

type Linked = DNSCredentialState & { _instance: InstanceRef; _instanceName: string };

function CredentialSwitch({ c, error, showInstance }: { c: Tagged<DNSCredential>; error?: string; showInstance: boolean }) {
  const can = useCan();
  const set = useSetDNSManagement(c._instance);
  const id = `dns-mgmt-${rowKey(c)}`;
  return (
    <li className="flex flex-wrap items-center gap-x-3 gap-y-1 py-1.5">
      <Switch
        id={id}
        checked={c.dns_management ?? false}
        disabled={!can("certs:write", "*") || set.isPending}
        onCheckedChange={(enabled) =>
          set.mutate(
            { id: c.id, enabled },
            {
              onSuccess: () => toast({ title: enabled ? "Used for DNS management" : "No longer used for DNS management", description: c.name }),
              onError: (e) => {
                const p = toProblem(e);
                toast({ title: "Not changed", description: [p.detail, p.hint].filter(Boolean).join(" "), tone: "danger" });
              },
            },
          )
        }
      />
      <label htmlFor={id} className="text-sm font-medium">
        {c.name}
        {showInstance && <span className="ml-1.5 font-normal text-muted">on {c._instanceName}</span>}
      </label>
      {error && (
        <span className="flex items-center gap-1 text-[13px] text-danger">
          <CircleAlert className="size-3.5" aria-hidden />
          {error}
        </span>
      )}
    </li>
  );
}

/** linked = the credentials list-dns-zones reports (with the reason their zones are missing). */
export function DNSCredentialsCard({ linked }: { linked: Linked[] }) {
  const can = useCan();
  const fleet = useFleetInstances();
  const selection = useSelection();
  const showInstance = fleet.isController && selection.value === "all";
  const { query } = useMergedList({
    op: "list-dns-credentials",
    local: dnsCredentialsQuery,
    pick: (b) => (b as { dns_credentials?: DNSCredential[] | null }).dns_credentials ?? [],
  });
  const [adding, setAdding] = useState(false);
  // a new credential goes to the chosen instance (this one under All)
  const target = selectionRef(selection.value) ?? null;
  const enable = useSetDNSManagement(target);
  const cf = (query.data ?? []).filter((c) => c.provider === "cloudflare");
  const errorOf = (c: Tagged<DNSCredential>) => linked.find((l) => l.id === c.id && l._instance === c._instance)?.error;

  return (
    <section className="mb-5 rounded-xl border border-line bg-surface px-4 py-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-sm font-semibold">Cloudflare credentials</h2>
          <p className="text-[13px] text-muted">
            Switched on = used for DNS management (this page and the DNS records of hosts) and for the DNS check of the host form. The token needs Zone → Zone → Read and
            Zone → DNS → Edit.
          </p>
        </div>
        {can("certs:write", "*") && (
          <Button size="sm" variant="secondary" onClick={() => setAdding(true)}>
            <Plus aria-hidden />
            Add Cloudflare credential
          </Button>
        )}
      </div>
      {cf.length > 0 ? (
        <ul className="mt-2 divide-y divide-line">
          {cf.map((c) => (
            <CredentialSwitch key={rowKey(c)} c={c} error={c.dns_management ? errorOf(c) : undefined} showInstance={showInstance} />
          ))}
        </ul>
      ) : (
        query.isSuccess && <p className="mt-2 text-[13px] text-muted">No Cloudflare DNS credential yet.</p>
      )}
      <InstanceProvider value={target}>
        <DNSCredentialDialog
          open={adding}
          onOpenChange={setAdding}
          provider="cloudflare"
          onSaved={(c) =>
            enable.mutate(
              { id: c.id, enabled: true },
              {
                onError: (e) => {
                  const p = toProblem(e);
                  toast({ title: "Saved, but not used for DNS management", description: [p.detail, p.hint].filter(Boolean).join(" "), tone: "danger" });
                },
              },
            )
          }
        />
      </InstanceProvider>
    </section>
  );
}
