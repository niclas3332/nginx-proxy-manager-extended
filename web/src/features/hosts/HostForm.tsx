import { Lock } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  useForm,
  useWatch,
  type Control,
  type FieldPath,
} from "react-hook-form";
import { Link, useNavigate } from "react-router";
import { ApiError, type Problem } from "../../api/client";
import { ChangePreviewDialog } from "../../components/ChangePreviewDialog";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { toast } from "../../components/ui/toast";
import { fieldErrors, problemCode } from "../../lib/problem";
import { savedButNotLoaded, useDryRunSave } from "../../lib/useDryRunSave";
import { StaleNote, useStaleGuard } from "../../lib/useStaleGuard";
import { useApps } from "../apps/api";
import { useCan, useMe } from "../auth/useMe";
import { useInstance, useListPath } from "../fleet/instance";
import { HostStatusPageButton } from "../uptime/StatusPageDialog";
import { fleetIdOf, onlyUnknownCredential, pickKindText, type PickKind } from "../fleet/fleetPick";
import { SharingProgress } from "../fleet/FleetPickNotes";
import { useFleetResolve } from "../fleet/useFleetPick";
import { useFleetInstances } from "../fleet/lists";
import { saveCertificate, type CertificateInput } from "../certificates/api";
import { useSites } from "../sites/api";
import {
  saveHost,
  useAccessLists,
  useAnalyticsSettings,
  useCertificates,
  useNetworks,
  useProxyProfiles,
  type Host,
  type HostInput,
} from "./api";
import {
  formFieldErrors,
  hasField,
  hasBlockResponse,
  hasLimits,
  hasSnippetSection,
  newCertBody,
  sourceOf,
  targetOf,
  toBody,
  toForm,
  type HostFormValues,
  type Kind,
} from "./model";
import { AccessSection } from "./sections/AccessSection";
import { AppSection } from "./sections/AppSection";
import { GeneralSection } from "./sections/GeneralSection";
import { hostDNSForSave } from "./HostDNSRecords";
import { HoneypotFields } from "./sections/HoneypotFields";
import { LimitsSection } from "./sections/LimitsSection";
import { ResponsesSection } from "./sections/ResponsesSection";
import { LocationsSection } from "./sections/LocationsSection";
import { NetworkSection } from "./sections/NetworkSection";
import { PrivacySection } from "./sections/PrivacySection";
import { ProfilesSection } from "./sections/ProfilesSection";
import { ProxySection } from "./sections/ProxySection";
import { RedirectSection } from "./sections/RedirectSection";
import { SiteSection } from "./sections/SiteSection";
import { SnippetSection } from "./sections/SnippetSection";
import { StreamSection } from "./sections/StreamSection";
import { TLSSection } from "./sections/TLSSection";

/** Problems that belong to one field: shown there as "detail hint". */
const codeFields: Record<string, FieldPath<HostFormValues>> = {
  domain_taken: "domains",
  port_taken: "stream.port",
  port_unavailable: "stream.port",
  name_taken: "name",
};

type MappedProblem = {
  /** Errors to show at form fields. */
  fields: { name: FieldPath<HostFormValues>; message: string }[];
  /** What the alert below the form shows; null when everything is shown at fields. */
  alert: Problem | null;
};

function mapProblem(
  p: Problem,
  v: HostFormValues,
  canSnippets: boolean,
): MappedProblem {
  const single = codeFields[p.code];
  if (single && hasField(single, v.kind, canSnippets)) {
    return {
      fields: [
        { name: single, message: [p.detail, p.hint].filter(Boolean).join(" ") },
      ],
      alert: null,
    };
  }
  const all = formFieldErrors(fieldErrors(p), v);
  const placed = all.filter((e) => hasField(e.name, v.kind, canSnippets));
  const fields = placed.map((e) => ({
    name: e.name as FieldPath<HostFormValues>,
    message: e.message,
  }));
  if (all.length > 0 && placed.length === all.length) {
    return {
      fields,
      alert: {
        status: p.status,
        code: p.code,
        detail: "Fix the fields marked in red, then preview again.",
      },
    };
  }
  // Field errors that have no input stay in the alert's list; drop the ones shown at fields.
  const shown = new Set(placed.map((e) => e.raw));
  const errors = p.errors?.filter(
    (e) =>
      !e.location ||
      !shown.has(
        e.location.replace(/^body\.?/, "").replace(/\[(\d+)\]/g, ".$1"),
      ),
  );
  return { fields, alert: { ...p, errors } };
}

/** What one save sends: the host, and the inline Let's Encrypt order when "New Let's Encrypt certificate" is chosen. */
type SaveBody = { host: HostInput; cert?: CertificateInput };

/**
 * The host as the dry run checks it before the new certificate exists: without a certificate, so without the HTTPS
 * switches and the deploy endpoint. The diff is what nginx serves right after the save too: a host whose certificate
 * is not issued yet stays HTTP-only.
 */
function withoutCertificate(b: HostInput): HostInput {
  return {
    ...b,
    certificate_id: "",
    tls: b.tls && { ...b.tls, force_https: false, hsts: false, hsts_subdomains: false },
    ...(b.deploy_endpoint ? { deploy_endpoint: false } : {}),
  };
}

/** The objects of the controller a save shares with the instance first (picked as fleetValue). */
function fleetPicks(b: SaveBody): PickKind[] {
  const out: PickKind[] = [];
  if (fleetIdOf(b.host.certificate_id ?? "") !== null) out.push("certificate");
  if (fleetIdOf(b.host.access_list_id ?? "") !== null) out.push("access_list");
  if (b.cert && fleetIdOf(b.cert.dns_credential_id ?? "") !== null) out.push("dns_credential");
  return out;
}

/**
 * The host and order as the dry run checks them while controller objects are picked that the instance has no copy of
 * yet: without such a certificate (as without a certificate) and access list; an order keeps the controller's DNS
 * credential ID, whose only refusal (unknown here) the caller ignores.
 */
function withoutFleetPicks(b: SaveBody): SaveBody {
  let host = b.host;
  if (fleetIdOf(host.certificate_id ?? "") !== null) host = withoutCertificate(host);
  if (fleetIdOf(host.access_list_id ?? "") !== null) host = { ...host, access_list_id: "" };
  const cred = b.cert ? fleetIdOf(b.cert.dns_credential_id ?? "") : null;
  return { host, cert: b.cert && cred !== null ? { ...b.cert, dns_credential_id: cred } : b.cert };
}

/**
 * Marks a problem of the certificate order as such. Its challenge and DNS credential errors go to the inline fields;
 * other field errors stay in the alert's list with their field name.
 */
function certProblem(e: unknown): never {
  if (!(e instanceof ApiError)) throw e;
  const p = e.problem;
  const errors = Object.entries(fieldErrors(p)).map(([k, message]) =>
    k === "challenge" || k === "dns_credential_id"
      ? { message, location: `body.new_cert.${k}` }
      : { message: `${k}: ${message}` },
  );
  throw new ApiError({
    ...p,
    detail: `New certificate: ${p.detail ?? p.title ?? p.code}`,
    errors: errors.length > 0 ? errors : undefined,
  });
}

const focusable =
  'input:not([disabled]), textarea:not([disabled]), button:not([disabled]), [tabindex]:not([tabindex="-1"])';

/** Live summary at the top of the form: where requests come in and where npme sends them. */
function RouteSummary({
  control,
  siteNames,
  appNames,
}: {
  control: Control<HostFormValues>;
  siteNames: Map<string, string>;
  appNames: Map<string, string>;
}) {
  const v = useWatch({ control }) as HostFormValues;
  const from = sourceOf(v);
  const to = targetOf(v, siteNames, appNames);
  const first = from[0];
  return (
    <div className="flex items-center gap-3 overflow-hidden rounded-xl border border-line bg-surface px-4 py-3 font-mono text-[13px]">
      <span className="min-w-0 truncate">
        {first ? (
          <>
            {first}
            {from.length > 1 && (
              <span className="text-muted"> +{from.length - 1}</span>
            )}
          </>
        ) : (
          <span className="font-sans text-muted">
            {v.kind === "stream" ? "port" : "your domain"}
          </span>
        )}
      </span>
      {/* The node in the middle is npme, as in the logo. */}
      <span aria-hidden className="relative h-px min-w-10 flex-1 bg-line">
        <span className="absolute top-1/2 left-1/2 size-2.5 -translate-1/2 rounded-full bg-accent ring-4 ring-surface" />
      </span>
      <span className="min-w-0 truncate text-right">
        {to || <span className="font-sans text-muted">target</span>}
      </span>
      <span className="sr-only">
        Requests for {from.join(", ") || "this host"} go to{" "}
        {to || "the target you enter below"}.
      </span>
    </div>
  );
}

/**
 * Create or edit form of a host. kind is fixed for the life of the form; siteId preselects the site of a new site
 * host, appId the app of a new app host. Save flow: Preview changes (dry run) → nginx diff → Save.
 * onDone (the form in a dialog, see HostDialog): called with the saved host instead of going to the hosts list;
 * Cancel then calls onCancel.
 */
export function HostForm({
  host,
  kind,
  siteId,
  appId,
  previews,
  onDone,
  onCancel,
}: {
  host?: Host;
  kind: Kind;
  siteId?: string;
  appId?: string;
  previews?: boolean;
  onDone?: (host: Host) => void;
  onCancel?: () => void;
}) {
  const navigate = useNavigate();
  const can = useCan();
  const instance = useInstance();
  const listPath = useListPath();
  const id = host?.id;
  const canSnippets = can("hosts:snippets", "host", id ?? "*");
  const canWrite = can("hosts:write", "host", id ?? "*");
  const form = useForm<HostFormValues>({
    defaultValues: toForm(host, kind, siteId, appId, previews),
    shouldFocusError: false,
  });

  const certs = useCertificates();
  const accessLists = useAccessLists();
  const networks = useNetworks();
  const profiles = useProxyProfiles();
  const analytics = useAnalyticsSettings();
  // list-sites answers 403 without any sites:read grant; the select then keeps the current choice.
  const readSites =
    useMe().data?.grants?.some((g) => g.scope === "sites:read") ?? false;
  const sites = useSites(kind === "site" && readSites);
  const siteNames = useMemo(
    () => new Map((sites.data ?? []).map((s) => [s.id, s.name])),
    [sites.data],
  );
  // list-apps shows only the apps the caller has apps:read for; without any such grant the select keeps the choice.
  const readApps =
    useMe().data?.grants?.some((g) => g.scope === "apps:read") ?? false;
  const apps = useApps(kind === "app" && readApps);
  const appNames = useMemo(
    () => new Map((apps.data ?? []).map((a) => [a.id, a.name])),
    [apps.data],
  );

  // Controller objects picked on another fleet instance: the save shares them with it first and uses their copies.
  const resolve = useFleetResolve();
  const fleet = useFleetInstances();
  const [sharing, setSharing] = useState<string | null>(null);
  // With an inline order: the preview checks the host (without the certificate) and the order; the save orders the
  // certificate first, then saves the host with it.
  const send = useCallback(
    async (input: SaveBody, dryRun: boolean) => {
      let b = input;
      const picks = fleetPicks(b);
      if (dryRun && picks.length > 0) b = withoutFleetPicks(b);
      if (!dryRun && picks.length > 0) {
        try {
          let { host, cert } = b;
          if (picks.includes("certificate")) {
            const c = await resolve("certificate", host.certificate_id ?? "", setSharing);
            form.setValue("certificate_id", c, { shouldDirty: true });
            host = { ...host, certificate_id: c };
          }
          if (picks.includes("access_list")) {
            const a = await resolve("access_list", host.access_list_id ?? "", setSharing);
            form.setValue("access_list_id", a, { shouldDirty: true });
            host = { ...host, access_list_id: a };
          }
          if (cert && picks.includes("dns_credential")) {
            const d = await resolve("dns_credential", cert.dns_credential_id ?? "", setSharing);
            form.setValue("new_cert.dns_credential_id", d, { shouldDirty: true });
            cert = { ...cert, dns_credential_id: d };
          }
          b = { host, cert };
        } finally {
          setSharing(null);
        }
      }
      // DNS records of the host (a real save may share a controller credential first; progress below the buttons)
      b = { ...b, host: { ...b.host, dns: await hostDNSForSave(form, dryRun, setSharing) } };
      if (!b.cert) return saveHost(b.host, id, dryRun, instance);
      if (dryRun) {
        const r = await saveHost(withoutCertificate(b.host), id, true, instance);
        await saveCertificate(b.cert, undefined, true, instance).catch((e: unknown) => {
          if (picks.includes("dns_credential") && e instanceof ApiError && onlyUnknownCredential(e.problem)) return;
          certProblem(e);
        });
        return r;
      }
      const c = (await saveCertificate(b.cert, undefined, false, instance).catch(certProblem)).certificate;
      // From here on the form uses the new certificate, so saving again after a failed host save orders no second one.
      form.setValue("new_cert.on", false);
      form.setValue("certificate_id", c.id, { shouldDirty: true });
      try {
        return await saveHost({ ...b.host, certificate_id: c.id }, id, false, instance);
      } catch (e) {
        if (problemCode(e) !== "nginx_reload_failed")
          toast({
            title: "Certificate ordered, host not saved",
            description: `"${c.name}" is now chosen in the form. Fix the problem below and save again.`,
            tone: "danger",
          });
        throw e;
      }
    },
    [id, form, instance, resolve],
  );
  const save = useDryRunSave(send);
  // The order of the open preview, shown in the dialog.
  const [order, setOrder] = useState<CertificateInput | null>(null);
  // The controller objects the open preview shares on save.
  const [picked, setPicked] = useState<PickKind[]>([]);
  const guard = useStaleGuard(
    form,
    host?.updated_at,
    () => toForm(host, kind, siteId, appId, previews),
    save.pending,
  );
  const alertRef = useRef<HTMLDivElement>(null);
  const formRef = useRef<HTMLFormElement>(null);
  // Focuses the first marked field in page order (also list inputs, selects and groups, which take no ref). A block
  // without a focusable control is scrolled into view; with nothing marked, the alert is.
  const focusFirstError = useCallback(() => {
    const el = formRef.current?.querySelector<HTMLElement>(
      '[aria-invalid="true"], [data-invalid]',
    );
    if (!el) {
      alertRef.current?.scrollIntoView({ block: "center", behavior: "smooth" });
      return;
    }
    const target = el.matches(focusable)
      ? el
      : (el.querySelector<HTMLElement>(
          '[aria-checked="true"]:not([disabled])',
        ) ?? el.querySelector<HTMLElement>(focusable));
    if (target) target.focus();
    else el.scrollIntoView({ block: "center", behavior: "smooth" });
  }, []);

  const mapped = useMemo(
    () =>
      save.problem
        ? mapProblem(save.problem, form.getValues(), canSnippets)
        : null,
    [save.problem, form, canSnippets],
  );

  useEffect(() => {
    if (!mapped) return;
    for (const f of mapped.fields)
      form.setError(f.name, { type: "server", message: f.message });
    if (mapped.fields.length === 0) {
      alertRef.current?.scrollIntoView({ block: "center", behavior: "smooth" });
      return;
    }
    const t = requestAnimationFrame(focusFirstError);
    return () => cancelAnimationFrame(t);
  }, [mapped, form, focusFirstError]);

  const onSubmit = (v: HostFormValues) => {
    const cert = newCertBody(v, (certs.data ?? []).map((c) => c.name));
    setOrder(cert ?? null);
    const b = { host: toBody(v, canSnippets), cert };
    setPicked(fleetPicks(b));
    return save.preview(b);
  };

  const confirm = () =>
    save.confirm().then(
      (r) => {
        toast({
          title: id ? "Host saved" : "Host created",
          description: r.host.name,
        });
        if (order)
          toast({
            title: "Certificate ordered",
            description: `Let's Encrypt issues "${order.name}" in the background. The host uses HTTPS once it is issued.`,
          });
        const dns = r.dns ?? [];
        const n = (a: string) => dns.filter((c) => c.action === a).length;
        const dnsDone = [n("create") && `${n("create")} created`, n("update") && `${n("update")} updated`, n("delete") && `${n("delete")} deleted`].filter(Boolean);
        if (dnsDone.length > 0) toast({ title: "DNS records", description: dnsDone.join(", ") });
        // certificate_mismatch: saved, but browsers will show a certificate error for some domains
        for (const w of r.warnings ?? [])
          toast({ title: w.code.startsWith("dns_") ? "Check the DNS records" : "Check the certificate", description: w.message, tone: "danger" });
        if (onDone) onDone(r.host);
        else navigate(listPath("/hosts"));
      },
      (e) => {
        if (!savedButNotLoaded(e, "host")) return;
        if (onCancel) onCancel();
        else navigate(listPath("/hosts"));
      },
    );

  const k = kind;
  const http = k !== "stream";
  // A honeypot has no access list, network, profiles, privacy or snippet (the API refuses them).
  const trap = k === "honeypot";

  return (
    <form
      ref={formRef}
      noValidate
      onSubmit={(e) => {
        // React passes events up through portals: in a dialog inside another form the submit must stop here.
        e.stopPropagation();
        if (!canWrite) {
          e.preventDefault();
          return;
        }
        form.clearErrors();
        return form.handleSubmit(onSubmit, () =>
          requestAnimationFrame(focusFirstError),
        )(e);
      }}
      className="space-y-5"
    >
      {guard.stale && <StaleNote what="host" onReload={guard.reload} />}
      <RouteSummary
        control={form.control}
        siteNames={siteNames}
        appNames={appNames}
      />
      {!canWrite && (
        <p className="flex items-center gap-2 rounded-lg border border-line bg-raised/60 px-3.5 py-2.5 text-sm text-muted">
          <Lock className="size-4 shrink-0" aria-hidden />
          Read only: changing hosts needs the hosts:write permission.
        </p>
      )}
      {k === "status" && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line bg-raised/50 px-3.5 py-2.5 text-[13px] text-muted">
          <span>
            {host
              ? "The status page of this host chooses the monitors it shows."
              : "Save the host first; then choose the monitors of its status page right here."}
          </span>
          {host && <HostStatusPageButton hostId={host.id} />}
        </div>
      )}
      {/* A disabled fieldset disables every input, switch, select and button inside it. */}
      <fieldset disabled={!canWrite} className="min-w-0 space-y-5">
        <GeneralSection form={form} hostId={id} />
        {k === "proxy" && <ProxySection form={form} />}
        {k === "proxy" && (
          <LocationsSection form={form} canSnippets={canSnippets} />
        )}
        {k === "redirect" && <RedirectSection form={form} />}
        {trap && <HoneypotFields form={form} certificates={certs.data ?? []} />}
        {k === "stream" && <StreamSection form={form} />}
        {k === "site" && (
          <SiteSection
            form={form}
            sites={sites.data}
            sitesError={!readSites || sites.isError}
          />
        )}
        {k === "app" && (
          <AppSection
            form={form}
            apps={apps.data}
            appsError={!readApps || apps.isError}
          />
        )}
        {http && (
          <TLSSection
            form={form}
            certificates={certs.data ?? []}
            certsError={certs.isError}
          />
        )}
        {http && !trap && (
          <AccessSection form={form} accessLists={accessLists.data ?? []} />
        )}
        {!trap && <NetworkSection form={form} networks={networks.data ?? []} />}
        {hasLimits(k) && <LimitsSection form={form} kind={k} />}
        {hasBlockResponse(k) && <ResponsesSection form={form} kind={k} />}
        {k === "proxy" && (
          <ProfilesSection form={form} profiles={profiles.data ?? []} />
        )}
        {http && k !== "admin" && !trap && (
          <PrivacySection form={form} globalLevel={analytics.data?.privacy} />
        )}
        {canSnippets && hasSnippetSection(k) && <SnippetSection form={form} />}
      </fieldset>

      <div ref={alertRef} className="scroll-mt-4">
        <ProblemAlert problem={mapped?.alert ?? null} fields={[]} />
      </div>

      {canWrite && (
        <div className="sticky bottom-0 z-10 -mx-4 flex flex-wrap items-center justify-end gap-2 border-t border-line bg-canvas/95 px-4 py-3 backdrop-blur sm:mx-0 sm:rounded-xl sm:border sm:bg-surface/95">
          <p className="mr-auto hidden text-[13px] text-muted sm:block">
            You see the nginx changes before anything is saved.
          </p>
          {onCancel ? (
            <Button variant="secondary" onClick={onCancel}>
              Cancel
            </Button>
          ) : (
            <Button asChild variant="secondary">
              <Link to={listPath("/hosts")}>Cancel</Link>
            </Button>
          )}
          <Button type="submit" pending={save.pending && save.diff === null}>
            Preview changes
          </Button>
        </div>
      )}

      <ChangePreviewDialog
        open={save.diff !== null}
        diff={save.diff ?? ""}
        pending={save.pending}
        title={id ? `Save "${host?.name}"` : "Create host"}
        confirmLabel={id ? "Save host" : "Create host"}
        onOpenChange={(o) => !o && save.reset()}
        onConfirm={confirm}
      >
        {picked.length > 0 && instance !== null && (
          <p className="rounded-lg bg-accent-soft/60 px-3 py-2 text-[13px]">
            npme first shares the {picked.map((k) => pickKindText[k]).join(", ")} from {fleet.localName} with {fleet.nameOf(instance)}, waits
            for the copy and saves with it.
            {(picked.includes("certificate") || picked.includes("access_list")) && " The changes below are without it."}
          </p>
        )}
        <SharingProgress text={sharing} />
        {order && (
          <p className="rounded-lg bg-accent-soft/60 px-3 py-2 text-[13px]">
            npme also orders a Let's Encrypt {order.staging ? "test certificate" : "certificate"} for{" "}
            <span className="font-mono wrap-anywhere">{(order.domains ?? []).join(", ")}</span>
            {order.name !== order.domains?.[0] && (
              <>
                {" "}
                (named <span className="font-medium">{order.name}</span>)
              </>
            )}
            . The changes below are without HTTPS: the host stays HTTP-only until the certificate is issued.
          </p>
        )}
      </ChangePreviewDialog>
    </form>
  );
}
