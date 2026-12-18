import { TriangleAlert } from "lucide-react";
import { Link } from "react-router";
import { Controller } from "react-hook-form";
import { FormField } from "../../../components/FormField";
import { Select, type SelectOption } from "../../../components/ui/select";
import {
  certState,
  uncoveredDomains,
  type Certificate,
  type CertState,
} from "../../../lib/certs";
import { hasSecurityHeaders, type SecurityHeaders } from "../model";
import { errorOf, Section, SwitchField, type HostFormApi } from "./fields";

// Radix Select does not allow "" as a value.
const none = "none";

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

function certOptions(certs: Certificate[], withNone: boolean): SelectOption[] {
  const now = Date.now();
  const opts: SelectOption[] = certs.map((c) => ({
    value: c.id,
    label: c.name,
    description: `${(c.domains ?? []).join(", ") || "no domains"} · ${stateText[certState(c, now)]}`,
  }));
  return withNone
    ? [{ value: none, label: "No certificate (HTTP only)" }, ...opts]
    : opts;
}

/**
 * Certificate and HTTPS options. Admin hosts need a certificate and always use HTTPS with HTTP/2 and HSTS, so they
 * get no switches.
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
  const kind = form.watch("kind");
  const admin = kind === "admin";
  const certId = form.watch("certificate_id");
  const hsts = form.watch("tls.hsts");
  const domains = form.watch("domains");
  const chosen = certificates.find((c) => c.id === certId);
  const known = chosen !== undefined;
  // The server checks the same on save and answers with a certificate_mismatch warning.
  const uncovered = chosen ? uncoveredDomains(chosen.domains ?? [], domains ?? []) : [];
  const options = certOptions(certificates, !admin);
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
                  Must cover the domains above. Add certificates on the{" "}
                  <Link
                    to="/certificates"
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
              value={field.value || (admin ? "" : none)}
              onValueChange={(v) => {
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
      {uncovered.length > 0 && (
        <p role="status" className="flex gap-2 rounded-lg border border-warn/30 bg-warn-soft px-3.5 py-2.5 text-[13px]">
          <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden />
          <span>
            The certificate does not cover <span className="font-mono">{uncovered.join(", ")}</span>. Browsers show a certificate error for{" "}
            {uncovered.length === 1 ? "this domain" : "these domains"}: add {uncovered.length === 1 ? "it" : "them"} to the certificate or pick
            another one. You can still save.
          </span>
        </p>
      )}
      {!admin && (
        <div className="space-y-4 border-t border-line pt-4">
          <SwitchField
            form={form}
            name="tls.force_https"
            label="Force HTTPS"
            help="Sends visitors who open http:// to https://."
            disabled={!certId}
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
            disabled={!certId}
            onChanged={(v) => !v && form.setValue("tls.hsts_subdomains", false)}
          />
          <SwitchField
            form={form}
            name="tls.hsts_subdomains"
            label="HSTS for subdomains"
            help="Applies HSTS to every subdomain too. Only when all subdomains have HTTPS."
            disabled={!certId || !hsts}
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
