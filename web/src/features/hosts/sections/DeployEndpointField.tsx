import { SwitchField, type HostFormApi } from "./fields";

/** "Deploy endpoint" switch of proxy, site and 404 hosts; off and disabled until the host has a certificate. */
export function DeployEndpointField({ form }: { form: HostFormApi }) {
  // A new Let's Encrypt certificate ordered on save counts as a certificate.
  const certId = form.watch("certificate_id") || form.watch("new_cert.on");
  const domain = form.watch("domains")[0] ?? "<domain>";
  return (
    <div className="border-t border-line pt-4">
      <SwitchField
        form={form}
        name="deploy_endpoint"
        label="Deploy endpoint"
        disabled={!certId}
        help={
          <>
            Accepts deploys from GitHub Actions at{" "}
            <span className="font-mono wrap-anywhere">
              https://{domain}/api/deploy
            </span>
            . Needs a certificate. Only this path is public; the admin UI stays
            internal.
            {!certId && (
              <span className="mt-1 block">
                Choose a certificate under HTTPS first.
              </span>
            )}
          </>
        }
      />
    </div>
  );
}
