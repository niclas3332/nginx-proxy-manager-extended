import { Plus, TriangleAlert } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { useListPath } from "../../fleet/instance";
import { Controller } from "react-hook-form";
import { FormField } from "../../../components/FormField";
import { Button } from "../../../components/ui/button";
import { RadioCards } from "../../../components/ui/radio-cards";
import { Select, type SelectOption } from "../../../components/ui/select";
import {
  certState,
  matchingCertificates,
  uncoveredDomains,
  type Certificate,
  type CertState,
} from "../../../lib/certs";
import { useCan } from "../../auth/useMe";
import { DNSCredentialDialog } from "../../dns-credentials/DNSCredentialDialog";
import {
  useDNSCredentials,
  useDNSProviders,
  type DNSCredential,
} from "../../dns-credentials/api";
import {
  credentialOptions,
  fleetCredentialOptions,
} from "../../dns-credentials/options";
import { fleetIdOf, offerOption } from "../../fleet/fleetPick";
import { SharedOnSaveNote } from "../../fleet/FleetPickNotes";
import { useFleetOffers } from "../../fleet/useFleetPick";
import {
  hasSecurityHeaders,
  hasWildcard,
  type SecurityHeaders,
} from "../model";
import { errorOf, Section, SwitchField, type HostFormApi } from "./fields";

// Radix Select does not allow "" as a value.
const none = "none";
/** Select value of the inline Let's Encrypt order (new_cert.on); certificate IDs are UUIDs, so it never collides. */
const newCert = "new";

const stateText: Record<CertState, string> = {
  valid: "valid",
  expiring: "expires soon",
  expired: "expired",
  pending: "waiting to be issued",
  failed: "issuing failed",
};

const securityHeaderOptions: {
  value: SecurityHeaders;
  label: string;
  description: string;
}[] = [
  {
    value: "none",
    label: "None",
    description: "npme adds no headers; the upstream's own pass through.",
  },
  {
    value: "basic",
    label: "Basic",
    description:
      "X-Content-Type-Options: nosniff, X-Frame-Options: SAMEORIGIN, Referrer-Policy: strict-origin-when-cross-origin.",
  },
  {
    value: "strict",
    label: "Strict",
    description:
      "X-Content-Type-Options: nosniff, X-Frame-Options: DENY, Referrer-Policy: no-referrer, Permissions-Policy (camera, microphone, geolocation, payment, usb off), Cross-Origin-Opener-Policy: same-origin, X-Permitted-Cross-Domain-Policies: none.",
  },
];

/** Option text of a certificate: whether it covers all domains, its domains, state and test mode. */
function describeCert(c: Certificate, match: boolean, now: number): string {
  return [
    match ? "Covers all domains" : "",
    (c.domains ?? []).join(", ") || "no domains",
    stateText[certState(c, now)],
    c.staging ? "test certificate" : "",
  ]
    .filter(Boolean)
    .join(" · ");
}

/**
 * Options of the certificate select: "No certificate" (withNone), the certificates that cover all domains (best
 * first, marked), the inline Let's Encrypt order (withNew), then the other certificates.
 */
function certOptions(
  certs: Certificate[],
  matching: Certificate[],
  domains: string[],
  now: number,
  withNone: boolean,
  withNew: boolean,
): SelectOption[] {
  const matchIds = new Set(matching.map((c) => c.id));
  const opt = (c: Certificate, match: boolean): SelectOption => ({
    value: c.id,
    label: c.name,
    description: describeCert(c, match, now),
  });
  const hasDomains = domains.some((d) => d.trim() !== "");
  return [
    ...(withNone ? [{ value: none, label: "No certificate (HTTP only)" }] : []),
    ...matching.map((c) => opt(c, true)),
    ...(withNew
      ? [
          {
            value: newCert,
            label: "New Let's Encrypt certificate for these domains",
            description: hasDomains
              ? "npme orders it when you save the host."
              : "Enter the domains above first.",
            disabled: !hasDomains,
          },
        ]
      : []),
    ...certs.filter((c) => !matchIds.has(c.id)).map((c) => opt(c, false)),
  ];
}

/** Settings of the inline Let's Encrypt order: challenge, DNS credential and test mode. */
function NewCertFields({
  form,
  domains,
  certificates,
}: {
  form: HostFormApi;
  domains: string[];
  certificates: Certificate[];
}) {
  const can = useCan();
  const creds = useDNSCredentials();
  const providers = useDNSProviders();
  const [addCred, setAddCred] = useState(false);
  const [fixCred, setFixCred] = useState(false);
  // On another fleet instance the controller's DNS credentials are offered too (shared on save).
  const fleetCreds = useFleetOffers<DNSCredential>(
    "dns_credential",
    creds.data,
  );
  const challenge = form.watch("new_cert.challenge");
  const credId = form.watch("new_cert.dns_credential_id");
  const wildcard = hasWildcard(domains);
  const dns = wildcard || challenge === "dns";
  const names = domains.filter((d) => d.trim() !== "");
  const chosenCred = creds.data?.find((c) => c.id === credId);
  const broken = chosenCred?.check.state === "invalid" ? chosenCred : undefined;
  return (
    <div className="space-y-4 rounded-lg border border-line bg-raised/40 p-4">
      <p className="text-[13px] text-muted">
        When you save, npme orders a certificate for{" "}
        <span className="font-mono wrap-anywhere">{names.join(", ")}</span> and
        uses it for this host. The host stays HTTP-only until Let's Encrypt has
        issued it.
      </p>
      <Controller
        control={form.control}
        name="new_cert.challenge"
        render={({ field }) => (
          <FormField
            label="How Let's Encrypt checks that you own the domains"
            error={errorOf(form, "new_cert.challenge")}
          >
            <RadioCards
              value={dns ? "dns" : field.value}
              onValueChange={field.onChange}
              options={[
                {
                  value: "http",
                  title: "HTTP (from the internet)",
                  disabled: wildcard,
                  description: wildcard
                    ? "Not possible for wildcard domains: Let's Encrypt allows only the DNS challenge for them."
                    : "Each domain must point to this server and port 80 must be reachable from the internet.",
                },
                {
                  value: "dns",
                  title: "DNS (through your DNS provider)",
                  description:
                    "npme adds a temporary TXT record through your DNS provider's API.",
                },
              ]}
            />
          </FormField>
        )}
      />
      {dns && (
        <Controller
          control={form.control}
          name="new_cert.dns_credential_id"
          rules={{
            validate: (v, all) =>
              !all.new_cert.on ||
              !(hasWildcard(all.domains) || all.new_cert.challenge === "dns") ||
              v !== "" ||
              "Choose a DNS credential.",
          }}
          render={({ field }) => (
            <div className="flex flex-col gap-2 sm:flex-row sm:items-start">
              <FormField
                label="DNS credential"
                required
                className="min-w-0 flex-1"
                error={errorOf(form, "new_cert.dns_credential_id")}
                help={
                  creds.isError
                    ? "You may not list DNS credentials."
                    : (creds.data ?? []).length === 0 &&
                        fleetCreds.offers.length === 0 &&
                        !creds.isPending
                      ? "No DNS credential yet: add the login of the company that hosts your domain's DNS."
                      : "The login npme uses to create the TXT record."
                }
              >
                <Select
                  value={field.value}
                  onValueChange={field.onChange}
                  options={[
                    ...credentialOptions(
                      creds.data ?? [],
                      providers.data ?? [],
                      certificates,
                    ),
                    ...fleetCredentialOptions(
                      fleetCreds.offers,
                      providers.data ?? [],
                      fleetCreds.group,
                    ),
                  ]}
                  placeholder={
                    creds.isPending ? "Loading…" : "Choose a DNS credential"
                  }
                />
              </FormField>
              {can("certs:write") && (
                <Button
                  variant="secondary"
                  className="sm:mt-7"
                  onClick={() => setAddCred(true)}
                >
                  <Plus aria-hidden />
                  Add DNS credential
                </Button>
              )}
            </div>
          )}
        />
      )}
      {dns && fleetIdOf(credId) !== null && (
        <SharedOnSaveNote
          what="DNS credential"
          controllerName={fleetCreds.controllerName}
          instanceName={fleetCreds.instanceName}
        />
      )}
      {dns && broken && (
        <p
          role="alert"
          className="flex flex-wrap items-center gap-2 text-[13px] text-danger"
        >
          This login did not work at its last test: the order will fail. Choose
          another one or fix it.
          {can("certs:write") && (
            <Button
              variant="secondary"
              size="sm"
              onClick={() => setFixCred(true)}
            >
              Fix “{broken.name}”
            </Button>
          )}
        </p>
      )}
      {broken && (
        <DNSCredentialDialog
          open={fixCred}
          onOpenChange={setFixCred}
          credential={broken}
        />
      )}
      <SwitchField
        form={form}
        name="new_cert.staging"
        label="Test certificate (staging)"
        help="Uses the Let's Encrypt test service. Browsers do not trust test certificates: use it only to try your setup."
      />
      <DNSCredentialDialog
        open={addCred}
        onOpenChange={setAddCred}
        onSaved={(c) =>
          form.setValue("new_cert.dns_credential_id", c.id, {
            shouldValidate: true,
          })
        }
      />
    </div>
  );
}

/**
 * Certificate and HTTPS options. Certificates that cover all domains come first; without a chosen certificate the best
 * one is offered with "Use it". "New Let's Encrypt certificate" orders one on save (see HostForm). Admin hosts need a
 * certificate and always use HTTPS with HTTP/2 and HSTS, so they get no switches and no inline order.
 */
export function TLSSection({
  form,
  certificates,
  certsError,
}: {
  form: HostFormApi;
  certificates: Certificate[];
  certsError: boolean;
}) {
  const listPath = useListPath();
  const can = useCan();
  const kind = form.watch("kind");
  const admin = kind === "admin";
  const honeypot = kind === "honeypot";
  const certId = form.watch("certificate_id");
  const ordering = form.watch("new_cert.on");
  const hsts = form.watch("tls.hsts");
  const domains = form.watch("domains") ?? [];
  // On another fleet instance the controller's certificates are offered too (shared on save).
  const fleetCerts = useFleetOffers<Certificate>(
    "certificate",
    certsError ? undefined : certificates,
  );
  const fleetUsable = fleetCerts.offers
    .filter((o) => !o.reason)
    .map((o) => o.item);
  const chosen =
    certificates.find((c) => c.id === certId) ??
    fleetUsable.find((c) => c.id === certId);
  const known = chosen !== undefined;
  // With a pending order the host gets a certificate on save, so the HTTPS switches may be turned on already.
  const hasCert = certId !== "" || ordering;
  // The server checks the same on save and answers with a certificate_mismatch warning.
  const uncovered = chosen
    ? uncoveredDomains(chosen.domains ?? [], domains)
    : [];
  const [now] = useState(() => Date.now());
  const matching = matchingCertificates(certificates, domains, now);
  const fleetMatching = matchingCertificates(fleetUsable, domains, now);
  const fleetMatchIds = new Set(fleetMatching.map((c) => c.id));
  const best =
    !certId && !ordering ? (matching[0] ?? fleetMatching[0]) : undefined;
  const bestFromFleet = best !== undefined && fleetIdOf(best.id) !== null;
  const withNew = !admin && can("certs:write");
  const options = [
    ...certOptions(certificates, matching, domains, now, !admin, withNew),
    ...[...fleetCerts.offers]
      .sort(
        (a, b) =>
          Number(fleetMatchIds.has(b.item.id)) -
          Number(fleetMatchIds.has(a.item.id)),
      )
      .map((o) =>
        offerOption(o, fleetCerts.group, (c) =>
          describeCert(c, fleetMatchIds.has(c.id), now),
        ),
      ),
  ];
  if (certId && !known)
    options.push({
      value: certId,
      label: "Certificate not visible to you",
      description: certId,
    });
  const clearHTTPS = () => {
    form.setValue("tls.force_https", false);
    form.setValue("tls.hsts", false);
    form.setValue("tls.hsts_subdomains", false);
    form.setValue("deploy_endpoint", false);
  };
  return (
    <Section
      title="HTTPS"
      description={
        admin
          ? "The admin UI is only served over HTTPS (with HTTP/2 and HSTS). Until the certificate is issued, the address answers 503."
          : honeypot
            ? "Use a certificate for this name only: issuing it puts the name into public Certificate Transparency logs, which scanners read. A wildcard certificate does not."
            : "With a certificate, visitors can use https://. The host stays HTTP-only until the certificate has been issued."
      }
    >
      <Controller
        control={form.control}
        name="certificate_id"
        rules={{
          validate: (v) =>
            !admin ||
            v !== "" ||
            "Choose a certificate. The admin UI needs HTTPS.",
        }}
        render={({ field }) => (
          <FormField
            label="Certificate"
            required={admin}
            error={errorOf(form, "certificate_id")}
            help={
              certsError ? (
                "You may not list certificates. The current choice is kept."
              ) : (
                <>
                  Must cover the domains above.{" "}
                  {withNew
                    ? "Choose \u201cNew Let's Encrypt certificate\u201d to order one here, or manage certificates on the "
                    : "Add certificates on the "}
                  <Link
                    to={listPath("/certificates")}
                    className="text-accent underline-offset-2 hover:underline"
                  >
                    Certificates
                  </Link>{" "}
                  page.
                </>
              )
            }
          >
            <Select
              value={ordering ? newCert : field.value || (admin ? "" : none)}
              onValueChange={(v) => {
                if (v === newCert) {
                  field.onChange("");
                  form.setValue("new_cert.on", true);
                  return;
                }
                form.setValue("new_cert.on", false);
                const id = v === none ? "" : v;
                field.onChange(id);
                if (!id) clearHTTPS();
              }}
              options={options}
              placeholder="Choose a certificate"
              disabled={certsError}
            />
          </FormField>
        )}
      />
      {best && (
        <div
          role="status"
          className="flex flex-wrap items-center gap-x-3 gap-y-2 rounded-lg border border-accent/30 bg-accent-soft/60 px-3.5 py-2.5 text-[13px]"
        >
          <span className="min-w-0 flex-1">
            Matching certificate
            {bestFromFleet ? ` on ${fleetCerts.controllerName}` : ""}:{" "}
            <span className="font-medium">{best.name}</span> (
            <span className="font-mono wrap-anywhere">
              {(best.domains ?? []).join(", ")}
            </span>
            )
          </span>
          <Button
            size="sm"
            variant="secondary"
            onClick={() =>
              form.setValue("certificate_id", best.id, { shouldDirty: true })
            }
          >
            Use it
          </Button>
        </div>
      )}
      {fleetIdOf(certId) !== null && (
        <SharedOnSaveNote
          what="certificate"
          controllerName={fleetCerts.controllerName}
          instanceName={fleetCerts.instanceName}
        />
      )}
      {ordering && withNew && (
        <NewCertFields
          form={form}
          domains={domains}
          certificates={certificates}
        />
      )}
      {uncovered.length > 0 && (
        <p
          role="status"
          className="flex gap-2 rounded-lg border border-warn/30 bg-warn-soft px-3.5 py-2.5 text-[13px]"
        >
          <TriangleAlert
            className="mt-0.5 size-4 shrink-0 text-warn"
            aria-hidden
          />
          <span>
            The certificate does not cover{" "}
            <span className="font-mono">{uncovered.join(", ")}</span>. Browsers
            show a certificate error for{" "}
            {uncovered.length === 1 ? "this domain" : "these domains"}: add{" "}
            {uncovered.length === 1 ? "it" : "them"} to the certificate or pick
            another one. You can still save.
          </span>
        </p>
      )}
      {honeypot && (
        <div className="border-t border-line pt-4">
          <SwitchField
            form={form}
            name="tls.http2"
            label="HTTP/2"
            help="Leave on unless a client has problems. A honeypot never redirects to HTTPS and sends no HSTS."
          />
        </div>
      )}
      {!admin && !honeypot && (
        <div className="space-y-4 border-t border-line pt-4">
          <SwitchField
            form={form}
            name="tls.force_https"
            label="Force HTTPS"
            help="Sends visitors who open http:// to https://."
            disabled={!hasCert}
          />
          <SwitchField
            form={form}
            name="tls.http2"
            label="HTTP/2 and HTTP/3"
            help="Faster page loads over HTTPS. Leave on unless a client has problems. HTTP/3 needs the UDP port; without it browsers use HTTP/2."
          />
          <SwitchField
            form={form}
            name="tls.hsts"
            label="HSTS"
            help="Tells browsers to use only HTTPS for this domain for two years. Hard to undo: turn on when HTTPS works."
            disabled={!hasCert}
            onChanged={(v) => !v && form.setValue("tls.hsts_subdomains", false)}
          />
          <SwitchField
            form={form}
            name="tls.hsts_subdomains"
            label="HSTS for subdomains"
            help="Applies HSTS to every subdomain too. Only when all subdomains have HTTPS."
            disabled={!hasCert || !hsts}
          />
        </div>
      )}
      {hasSecurityHeaders(kind) && (
        <div className="border-t border-line pt-4">
          <Controller
            control={form.control}
            name="security_headers"
            render={({ field }) => (
              <FormField
                label="Security headers"
                help="Sent with every response, over HTTP and HTTPS, instead of the same headers from the upstream. No Content-Security-Policy: add one with a snippet."
                error={errorOf(form, "security_headers")}
              >
                <Select
                  value={field.value}
                  onValueChange={field.onChange}
                  options={securityHeaderOptions}
                  className="sm:max-w-96"
                />
              </FormField>
            )}
          />
        </div>
      )}
    </Section>
  );
}
