// The LAN addresses of every instance (Settings form under All, one input per instance): where the domains of a host
// only private networks may reach point. Set addresses replace the private addresses npme detects on its own network
// interfaces; empty = automatic detection.
import { clientFor, unwrap } from "../../api/client";
import type { components } from "../../api/schema";
import { QueryState } from "../../components/QueryState";
import { Skeleton } from "../../components/ui/skeleton";
import { useCan } from "../auth/useMe";
import { FfOwn, FleetSaveBar, FleetScope, FleetStale, ownText, useFleetForm } from "../fleet/FleetForm";
import { invalidateFor, type InstanceRef } from "../fleet/instance";

type LANSettings = Omit<components["schemas"]["LanSettingsBody"], "$schema">;
type Values = { lan: string };

export const lanSettingsKey = ["settings", "lan-addresses"] as const;

/** The addresses of the text field (comma or space separated). */
export function parseLANText(text: string): string[] {
  return [...new Set(text.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean))];
}

/** A message when the text is no list of up to 10 IP addresses (the server checks each address exactly). */
export function lanTextError(text: string): string | undefined {
  const list = parseLANText(text);
  if (list.length > 10) return "At most 10 addresses.";
  const bad = list.find((s) => !/^[0-9.]+$/.test(s) && !/^[0-9a-fA-F:.]+$/.test(s));
  return bad ? `${bad} is not an IP address.` : undefined;
}

/** The line under an instance's input: what npme uses with this text (set addresses replace the detection). */
export function lanDetectedNote(text: string, detected: string[]): string {
  const auto = detected.length > 0 ? `detected: ${detected.join(", ")}` : "npme detects no LAN address on the network interfaces";
  if (parseLANText(text).length > 0) return `Only these addresses count (they replace the detection; ${auto}). Empty the field to use automatic detection.`;
  return detected.length > 0 ? `Automatic, ${auto}.` : `Automatic: ${auto}. Enter the address.`;
}

async function putLAN(ref: InstanceRef, v: Values) {
  try {
    unwrap(await clientFor(ref).PUT("/api/v1/settings/lan-addresses", { body: { lan_addresses: parseLANText(v.lan) } }));
  } finally {
    await Promise.all([invalidateFor(ref, lanSettingsKey), invalidateFor(ref, ["system", "public-addresses"]), invalidateFor(ref, ["hosts", "dns-check"])]);
  }
}

/** DNS page: the LAN addresses of the instance(s). */
export function LANAddressesCard() {
  const can = useCan();
  const readOnly = !can("settings:write", "*");
  const form = useFleetForm<LANSettings, Values>({
    op: "get-lan-address-settings",
    queryKey: lanSettingsKey,
    what: "LAN addresses",
    toValues: (b) => ({ lan: (b.lan_addresses ?? []).join(", ") }),
    own: ["lan"],
    validate: { lan: lanTextError },
    write: (ref, v) => putLAN(ref, v),
    enabled: can("hosts:write", "*") || can("settings:write", "*"),
  });
  if (!can("hosts:write", "*") && !can("settings:write", "*")) return null;
  const body = new Map(form.rows.map((r) => [r.id, r.body]));
  return (
    <section className="mb-5 rounded-xl border border-line bg-surface px-4 py-3">
      <h2 className="text-sm font-semibold">LAN addresses</h2>
      <p className="mb-3 text-[13px] text-muted">
        A host only for your network (network &quot;Local network only&quot;, VPN, or custom networks that are all private) must point to the server&apos;s address in
        your network, not its public one. Empty = automatic: npme uses the private addresses it detects on its own network interfaces. Addresses entered here
        replace the detection: enter them when npme detects a wrong address or none, for example in a container on a Docker bridge network. They belong to
        this machine: backups and the YAML export never carry them.
      </p>
      <QueryState query={form.query} loading={<Skeleton className="h-16" />} isEmpty={() => false}>
        {() => (
          <form noValidate onSubmit={(e) => e.preventDefault()} className="space-y-4">
            <FleetScope form={form} />
            <FleetStale form={form} what="LAN addresses" />
            <fieldset disabled={readOnly} className="min-w-0 space-y-4">
              <FfOwn
                own={form.own("lan")}
                label="LAN addresses"
                format={(v) => v || "automatic"}
                help="Up to 10 IPv4 or IPv6 addresses, separated by commas. Empty = automatic detection."
                control={(item, aria) => {
                  const seen = body.get(item.id)?.interface_addresses ?? [];
                  const placeholder = seen.length > 0 ? `automatic: ${seen.join(", ")}` : "automatic: none detected";
                  return (
                    <div>
                      {ownText({ mono: true, placeholder, className: "max-w-md" })(item, aria)}
                      <p className="mt-1 text-xs text-muted">{lanDetectedNote(item.value, seen)}</p>
                    </div>
                  );
                }}
              />
            </fieldset>
            <FleetSaveBar
              form={form}
              label="Save LAN addresses"
              readOnly={readOnly}
              readOnlyText="You can see the LAN addresses, but changing them needs the settings:write permission."
            />
          </form>
        )}
      </QueryState>
    </section>
  );
}
