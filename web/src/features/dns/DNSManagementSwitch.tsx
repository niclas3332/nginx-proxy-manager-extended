// Inline "DNS management" switch of a Cloudflare credential (DNS credentials page): the same link as on the DNS page
// and in the host form's DNS check (one link per credential).
import { useId } from "react";
import { Link } from "react-router";
import { Switch } from "../../components/ui/switch";
import { toast } from "../../components/ui/toast";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import type { DNSCredential } from "../dns-credentials/api";
import type { InstanceRef } from "../fleet/instance";
import { useSetDNSManagement } from "./api";

export function DNSManagementSwitch({ credential, instance, readOnly }: { credential: DNSCredential; instance: InstanceRef; readOnly: boolean }) {
  const can = useCan();
  const set = useSetDNSManagement(instance);
  const id = useId();
  const on = credential.dns_management ?? false;
  return (
    <span className="relative z-10 mt-1 flex items-center gap-1.5 text-xs text-muted">
      <Switch
        id={id}
        checked={on}
        disabled={readOnly || !can("certs:write", "*") || set.isPending}
        className="scale-90"
        onCheckedChange={(enabled) =>
          set.mutate(
            { id: credential.id, enabled },
            {
              onSuccess: () => toast({ title: enabled ? "Used for DNS management" : "No longer used for DNS management", description: credential.name }),
              onError: (e) => {
                const p = toProblem(e);
                toast({ title: "Not changed", description: [p.detail, p.hint].filter(Boolean).join(" "), tone: "danger" });
              },
            },
          )
        }
      />
      <label htmlFor={id}>DNS management</label>
      {on && (
        <Link to="/dns" className="text-accent hover:underline">
          Records
        </Link>
      )}
    </span>
  );
}
