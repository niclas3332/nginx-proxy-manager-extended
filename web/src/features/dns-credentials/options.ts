import type { SelectOption } from "../../components/ui/select";
import type { Certificate } from "../../lib/certs";
import { offerOption, type FleetOffer } from "../fleet/fleetPick";
import type { DNSCredential, DNSProvider } from "./api";

const credStateText = { ok: "works", invalid: "does not work", untested: "not tested" } as const;
const stateRank = { ok: 0, untested: 1, invalid: 2 } as const;

/**
 * Options of a DNS credential select: working logins first; each option says the provider, whether the login works
 * and which other certificates use it. exceptCertId is the certificate being edited (not counted as "other").
 */
export function credentialOptions(
  creds: DNSCredential[],
  providers: DNSProvider[],
  certs: Certificate[],
  exceptCertId?: string,
): SelectOption[] {
  return [...creds]
    .sort((a, b) => stateRank[a.check.state] - stateRank[b.check.state] || a.name.localeCompare(b.name))
    .map((c) => {
      const others = certs.filter((x) => x.dns_credential_id === c.id && x.id !== exceptCertId).map((x) => x.name);
      const used =
        others.length === 0 ? "not used by other certificates" : `also used by ${others.slice(0, 3).join(", ")}${others.length > 3 ? ` +${others.length - 3}` : ""}`;
      return {
        value: c.id,
        label: c.name,
        description: [providers.find((p) => p.code === c.provider)?.name ?? c.provider, credStateText[c.check.state], used].join(" · "),
      };
    });
}

/** Options of the controller's DNS credentials offered on another instance (useFleetOffers), under group. */
export function fleetCredentialOptions(offers: FleetOffer<DNSCredential>[], providers: DNSProvider[], group: string): SelectOption[] {
  return offers.map((o) =>
    offerOption(o, group, (c) => [providers.find((p) => p.code === c.provider)?.name ?? c.provider, credStateText[c.check.state]].join(" · ")),
  );
}
