import { CircleCheck, FileUp, Plus, X } from "lucide-react";
import { useEffect, useId, useMemo, useRef, useState, type ReactNode } from "react";
import { Controller, useForm, useWatch, type FieldPath } from "react-hook-form";
import { ApiError, type Problem } from "../../api/client";
import { FormField } from "../../components/FormField";
import { ListInput } from "../../components/ListInput";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { RadioCards } from "../../components/ui/radio-cards";
import { Select } from "../../components/ui/select";
import { Switch } from "../../components/ui/switch";
import { Textarea } from "../../components/ui/textarea";
import { cn } from "../../lib/cn";
import { fieldErrors, toProblem } from "../../lib/problem";
import { StaleNote, useStaleGuard } from "../../lib/useStaleGuard";
import { useCan } from "../auth/useMe";
import { useInstance } from "../fleet/instance";
import { fleetIdOf, onlyUnknownCredential } from "../fleet/fleetPick";
import { SharedOnSaveNote, SharingProgress } from "../fleet/FleetPickNotes";
import { useFleetOffers, useFleetResolve } from "../fleet/useFleetPick";
import { DNSCredentialDialog } from "../dns-credentials/DNSCredentialDialog";
import { useDNSCredentials, useDNSProviders, type DNSCredential } from "../dns-credentials/api";
import { credentialOptions, fleetCredentialOptions } from "../dns-credentials/options";
import { saveCertificate, useCertificateList, type Certificate, type CertificateInput } from "./api";

export type Source = "acme" | "custom";

type Values = {
  name: string;
  domains: string[];
  challenge: string;
  dns_credential_id: string;
  email: string;
  staging: boolean;
  key_type: string;
  /** Custom on edit: off = rename only, the uploaded certificate stays. */
  upload: boolean;
  cert_pem: string;
  key_pem: string;
};

function toForm(c: Certificate | undefined, source: Source): Values {
  return {
    name: c?.name ?? "",
    domains: source === "acme" ? (c?.domains ?? []) : [],
    challenge: c?.challenge || "http",
    dns_credential_id: c?.dns_credential_id ?? "",
    email: c?.email ?? "",
    staging: c?.staging ?? false,
    key_type: (source === "acme" && c?.key_type) || "ec256",
    upload: !c,
    cert_pem: "",
    key_pem: "",
  };
}

function toBody(v: Values, source: Source): CertificateInput {
  if (source === "custom") {
    return v.upload ? { name: v.name.trim(), source, cert_pem: v.cert_pem, key_pem: v.key_pem } : { name: v.name.trim(), source };
  }
  return {
    name: v.name.trim(),
    source,
    domains: v.domains,
    challenge: v.challenge,
    ...(v.challenge === "dns" ? { dns_credential_id: v.dns_credential_id } : {}),
    email: v.email.trim(),
    staging: v.staging,
    key_type: v.key_type,
  };
}

const isWildcard = (d: string) => d.startsWith("*.");

/** API field names → form fields ("domains[2]" → "domains", "certificate" → "cert_pem"); null = not a form field. */
function formField(key: string): FieldPath<Values> | null {
  if (/^domains(\.\d+)?$/.test(key)) return "domains";
  if (key === "certificate" || key === "cert_pem") return "cert_pem";
  if (key === "private_key" || key === "key_pem") return "key_pem";
  if (["name", "challenge", "dns_credential_id", "email", "key_type"].includes(key)) return key as FieldPath<Values>;
  return null;
}

function mapProblem(p: Problem, v: Values): { fields: Partial<Record<FieldPath<Values>, string>>; alert: Problem | null } {
  if (p.code === "name_taken") return { fields: { name: [p.detail, p.hint].filter(Boolean).join(" ") }, alert: null };
  const fields: Partial<Record<FieldPath<Values>, string>> = {};
  let other = false;
  for (const [k, msg] of Object.entries(fieldErrors(p))) {
    const f = formField(k);
    const m = /^domains\.(\d+)$/.exec(k);
    if (f) fields[f] ??= m && v.domains[Number(m[1])] ? `${v.domains[Number(m[1])]}: ${msg}` : msg;
    else other = true;
  }
  if (Object.keys(fields).length > 0 && !other) return { fields, alert: { status: p.status, code: p.code, detail: "Fix the fields marked in red, then try again." } };
  return { fields, alert: p };
}

const maxPemBytes = 64 * 1024;

/** FNV-1a hash of the form values: tells whether they changed since "Check" without keeping a copy (the key PEM). */
function fingerprint(v: unknown): number {
  const s = JSON.stringify(v);
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 0x01000193);
  return h >>> 0;
}

/**
 * PEM text: paste into the textarea or load a file. secret (private key): a loaded file is not shown, only its name,
 * so the key does not sit on screen.
 */
function PemInput({
  value,
  onChange,
  secret,
  placeholder,
  ...aria
}: {
  value: string;
  onChange: (v: string) => void;
  secret?: boolean;
  placeholder: string;
  id?: string;
  "aria-labelledby"?: string;
  "aria-describedby"?: string;
  "aria-invalid"?: boolean;
  "aria-required"?: boolean;
}) {
  const file = useRef<HTMLInputElement>(null);
  const [loaded, setLoaded] = useState<string | null>(null);
  const [fileError, setFileError] = useState<string | null>(null);
  const errorId = useId();

  const load = async (f: File | undefined) => {
    if (!f) return;
    setFileError(null);
    if (f.size > maxPemBytes) {
      setFileError(`${f.name} is larger than 64 KB; this is not a PEM file.`);
      return;
    }
    onChange(await f.text());
    setLoaded(f.name);
  };
  const showLoaded = secret && loaded !== null && value !== "";

  return (
    <div>
      {showLoaded ? (
        <div
          role="group"
          aria-labelledby={aria["aria-labelledby"]}
          aria-describedby={aria["aria-describedby"]}
          className="flex items-center gap-3 rounded-md border border-line bg-canvas/50 px-3 py-2.5"
        >
          <CircleCheck className="size-4 shrink-0 text-ok" aria-hidden />
          <span className="min-w-0 flex-1 truncate text-sm">
            Loaded from <span className="font-mono text-[13px]">{loaded}</span>
          </span>
          <Button
            variant="ghost"
            size="sm"
            onClick={() => {
              onChange("");
              setLoaded(null);
            }}
          >
            <X aria-hidden />
            Remove
          </Button>
        </div>
      ) : (
        <Textarea
          mono
          rows={6}
          value={value}
          onChange={(e) => {
            onChange(e.target.value);
            setLoaded(null);
          }}
          placeholder={placeholder}
          autoComplete="off"
          className="text-[12px] leading-5"
          {...aria}
          aria-describedby={[aria["aria-describedby"], fileError ? errorId : undefined].filter(Boolean).join(" ") || undefined}
        />
      )}
      <div className="mt-2 flex flex-wrap items-center gap-2">
        <Button variant="secondary" size="sm" onClick={() => file.current?.click()}>
          <FileUp aria-hidden />
          Load from file
        </Button>
        <input
          ref={file}
          type="file"
          accept=".pem,.crt,.cer,.key,.txt,application/x-pem-file"
          className="sr-only"
          tabIndex={-1}
          aria-hidden
          onChange={(e) => {
            void load(e.target.files?.[0]);
            e.target.value = "";
          }}
        />
        {fileError && (
          <span id={errorId} className="text-[13px] text-danger">
            {fileError}
          </span>
        )}
      </div>
    </div>
  );
}

function Section({ title, description, children }: { title: string; description?: ReactNode; children: ReactNode }) {
  return (
    <Card>
      <CardHeader title={title} description={description} />
      <CardContent className="space-y-5">{children}</CardContent>
    </Card>
  );
}

function SwitchRow({ label, help, checked, onChange, children }: { label: string; help: ReactNode; checked: boolean; onChange: (v: boolean) => void; children?: ReactNode }) {
  const id = useId();
  return (
    <div className="flex items-start justify-between gap-4">
      <div className="min-w-0">
        <label htmlFor={id} className="flex flex-wrap items-center gap-2 text-sm font-medium">
          {label}
          {children}
        </label>
        <p id={`${id}-help`} className="mt-0.5 text-[13px] text-muted">
          {help}
        </p>
      </div>
      <Switch id={id} checked={checked} onCheckedChange={onChange} aria-describedby={`${id}-help`} className="mt-0.5" />
    </div>
  );
}

const keyTypes = [
  { value: "ec256", label: "ECDSA P-256 (recommended)", description: "Small and fast; every current browser supports it." },
  { value: "ec384", label: "ECDSA P-384", description: "Larger elliptic curve key." },
  { value: "rsa2048", label: "RSA 2048", description: "For very old clients that do not support ECDSA." },
  { value: "rsa4096", label: "RSA 4096", description: "Larger RSA key; slower handshakes." },
];

/**
 * Create (cert undefined) or edit a certificate of one source. "Check" sends dry_run=true; save sends the body for
 * real and calls onSaved. The PEM and key stay in this form only: they are not put into the query cache.
 */
export function CertificateForm({
  source,
  cert,
  onSaved,
  cancel,
  readOnly = false,
}: {
  source: Source;
  cert?: Certificate;
  onSaved: (c: Certificate) => void;
  cancel: ReactNode;
  /** Shows the values without Check and Save. */
  readOnly?: boolean;
}) {
  const can = useCan();
  const inst = useInstance();
  const id = cert?.id;
  const form = useForm<Values>({ defaultValues: toForm(cert, source), shouldFocusError: false });
  const [domains, challenge, upload] = useWatch({ control: form.control, name: ["domains", "challenge", "upload"] });
  const creds = useDNSCredentials();
  const providers = useDNSProviders();
  const allCerts = useCertificateList(challenge === "dns");
  const [addCred, setAddCred] = useState(false);
  const [problem, setProblem] = useState<Problem | null>(null);
  // "Looks good" holds only for the values that were checked: any edit makes it stale.
  const all = useWatch({ control: form.control });
  const [checkedFor, setCheckedFor] = useState<number | null>(null);
  const checked = checkedFor !== null && checkedFor === fingerprint(all);
  const [pending, setPending] = useState<"check" | "save" | null>(null);
  // On another fleet instance the controller's DNS credentials are offered too; the save shares the chosen one first.
  const fleetCreds = useFleetOffers<DNSCredential>("dns_credential", creds.data);
  const resolve = useFleetResolve();
  const [sharing, setSharing] = useState<string | null>(null);
  const guard = useStaleGuard(form, cert?.updated_at, () => toForm(cert, source), pending === "save");
  const formRef = useRef<HTMLFormElement>(null);
  const wildcard = domains.some(isWildcard);
  const mapped = useMemo(() => (problem ? mapProblem(problem, form.getValues()) : null), [problem, form]);
  const err = (name: FieldPath<Values>) => form.getFieldState(name, form.formState).error?.message;


  useEffect(() => {
    if (!mapped) return;
    for (const [name, message] of Object.entries(mapped.fields)) form.setError(name as FieldPath<Values>, { type: "server", message });
    const t = requestAnimationFrame(() => formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus());
    return () => cancelAnimationFrame(t);
  }, [mapped, form]);

  const run = (dryRun: boolean) =>
    form.handleSubmit(
      async (v) => {
        setProblem(null);
        setCheckedFor(null);
        setPending(dryRun ? "check" : "save");
        try {
          let body = toBody(v, source);
          const fleetCred = fleetIdOf(body.dns_credential_id ?? "");
          if (fleetCred !== null && dryRun) body = { ...body, dns_credential_id: fleetCred };
          else if (fleetCred !== null) {
            // shares the controller's credential with this instance and orders with its copy
            const copy = await resolve("dns_credential", body.dns_credential_id ?? "", setSharing);
            setSharing(null);
            form.setValue("dns_credential_id", copy);
            body = { ...body, dns_credential_id: copy };
          }
          const r = await saveCertificate(body, id, dryRun, inst).catch((e: unknown) => {
            // the instance does not know the controller's credential before the share: everything else passed
            if (dryRun && fleetCred !== null && e instanceof ApiError && onlyUnknownCredential(e.problem)) return null;
            throw e;
          });
          if (dryRun || !r) setCheckedFor(fingerprint(v));
          else {
            // The saved version is the new start; the stored PEM and key are not kept in the form.
            form.reset(toForm(r.certificate, source));
            onSaved(r.certificate);
          }
        } catch (e) {
          setProblem(toProblem(e));
        } finally {
          setSharing(null);
          setPending(null);
        }
      },
      () => requestAnimationFrame(() => formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus()),
    );

  // Working logins first; each option says whether the login works and which other certificates use it.
  const credOptions = [
    ...credentialOptions(creds.data ?? [], providers.data ?? [], allCerts.data ?? [], id),
    ...fleetCredentialOptions(fleetCreds.offers, providers.data ?? [], fleetCreds.group),
  ];

  return (
    <form
      ref={formRef}
      noValidate
      onSubmit={(e) => {
        form.clearErrors();
        return run(false)(e);
      }}
      className="space-y-5"
    >
      {guard.stale && !readOnly && <StaleNote what="certificate" onReload={guard.reload} />}
      <fieldset disabled={readOnly} className="min-w-0 space-y-5">
        <Section title="General">
          <FormField label="Name" required help='Shown when you pick the certificate on a host, for example "Shop" or "Wildcard example.com".' error={err("name")}>
            <Input placeholder="Shop" {...form.register("name", { validate: (v) => v.trim() !== "" || "Enter a name." })} />
          </FormField>
        </Section>

        {source === "acme" ? (
          <>
            <Section
              title="Domains"
              description={
                <>
                  The names the certificate covers. <span className="font-mono text-[13px]">*.example.com</span> (a wildcard) covers every name one level
                  below it, like <span className="font-mono text-[13px]">shop.example.com</span>, but not <span className="font-mono text-[13px]">example.com</span>{" "}
                  itself: add both if you need both.
                </>
              }
            >
              <Controller
                control={form.control}
                name="domains"
                rules={{ validate: (v) => v.length > 0 || "Add at least one domain." }}
                render={({ field }) => (
                  <FormField label="Domain names" required error={err("domains")} help="Type a name and press Enter. Up to 100 names.">
                    <ListInput
                      value={field.value}
                      onChange={(v) => {
                        field.onChange(v);
                        if (v.some(isWildcard)) form.setValue("challenge", "dns");
                      }}
                      placeholder="shop.example.com"
                    />
                  </FormField>
                )}
              />
            </Section>

            <Section title="How Let's Encrypt checks that you own the domains">
              <Controller
                control={form.control}
                name="challenge"
                render={({ field }) => (
                  <FormField label="Challenge" error={err("challenge")}>
                    <RadioCards
                      value={field.value}
                      onValueChange={field.onChange}
                      options={[
                        {
                          value: "http",
                          title: "HTTP (from the internet)",
                          disabled: wildcard,
                          description: wildcard
                            ? "Not possible for wildcard domains: Let's Encrypt allows only the DNS challenge for them."
                            : "Let's Encrypt fetches a file from http://<domain>/. Each domain must point to this server and port 80 must be reachable from the internet.",
                        },
                        {
                          value: "dns",
                          title: "DNS (through your DNS provider)",
                          description:
                            "npme adds a temporary TXT record through your DNS provider's API. Works for wildcards and for servers the internet cannot reach.",
                        },
                      ]}
                    />
                  </FormField>
                )}
              />
              {wildcard && (
                <p className="rounded-lg bg-accent-soft/60 px-3 py-2 text-[13px]">
                  A wildcard domain is in the list, so the DNS challenge is required.
                </p>
              )}
              {challenge === "dns" && (
                <Controller
                  control={form.control}
                  name="dns_credential_id"
                  rules={{ validate: (v, all) => all.challenge !== "dns" || v !== "" || "Choose a DNS credential." }}
                  render={({ field }) => (
                    <div className="space-y-1.5">
                      <div className="flex flex-col gap-2 sm:flex-row sm:items-start">
                        <FormField
                          label="DNS credential"
                          required
                          className="min-w-0 flex-1"
                          error={err("dns_credential_id")}
                          help={
                            creds.isError
                              ? "You may not list DNS credentials."
                              : credOptions.length === 0
                                ? "No DNS credential yet: add the login of the company that hosts your domain's DNS."
                                : "The login npme uses to create the TXT record."
                          }
                        >
                          <Select
                            value={field.value}
                            onValueChange={field.onChange}
                            options={credOptions}
                            placeholder={creds.isPending ? "Loading…" : "Choose a DNS credential"}
                          />
                        </FormField>
                        {can("certs:write") && (
                          <Button variant="secondary" className="sm:mt-7" onClick={() => setAddCred(true)}>
                            <Plus aria-hidden />
                            Add DNS credential
                          </Button>
                        )}
                      </div>
                      {fleetIdOf(field.value) !== null && (
                        <SharedOnSaveNote what="DNS credential" controllerName={fleetCreds.controllerName} instanceName={fleetCreds.instanceName} />
                      )}
                      {creds.data?.find((c) => c.id === field.value)?.check.state === "invalid" && (
                        <p role="alert" className="text-[13px] text-danger">
                          This login did not work at its last test: orders with it fail. Choose another one or fix it on the DNS credentials page.
                        </p>
                      )}
                    </div>
                  )}
                />
              )}
            </Section>

            <Section title="Options">
              <FormField
                label="Email"
                error={err("email")}
                help="Optional. Let's Encrypt may write here about problems with your certificates. npme renews them by itself."
              >
                <Input type="email" autoComplete="email" placeholder="admin@example.com" {...form.register("email")} />
              </FormField>
              <Controller
                control={form.control}
                name="key_type"
                render={({ field }) => (
                  <FormField label="Key type" error={err("key_type")} help="Keep the recommended type unless an old client needs RSA.">
                    <Select value={field.value} onValueChange={field.onChange} options={keyTypes} />
                  </FormField>
                )}
              />
              <Controller
                control={form.control}
                name="staging"
                render={({ field }) => (
                  <SwitchRow
                    label="Test certificate (staging)"
                    help="Uses the Let's Encrypt test service, which has no tight rate limits. Test certificates are not trusted by browsers: visitors see a warning. Use it to try your setup, then turn it off."
                    checked={field.value}
                    onChange={field.onChange}
                  />
                )}
              />
            </Section>
            {cert && (
              <p className="text-[13px] text-muted">
                Changing the domains, challenge, DNS credential, key type or test mode orders a new certificate. The current one is served until the new one
                arrives.
              </p>
            )}
          </>
        ) : (
          <Section
            title="Certificate files"
            description="PEM text as your certificate authority sent it: it starts with -----BEGIN. The domains are read from the certificate."
          >
            {cert && (
              <Controller
                control={form.control}
                name="upload"
                render={({ field }) => (
                  <SwitchRow
                    label="Upload a new certificate"
                    help={
                      field.value
                        ? "The new files replace the uploaded certificate. If a host uses it, nginx loads it first; nothing changes if nginx rejects it."
                        : "Off: only the name changes and the uploaded certificate stays."
                    }
                    checked={field.value}
                    onChange={field.onChange}
                  />
                )}
              />
            )}
            {upload && (
              <>
                <Controller
                  control={form.control}
                  name="cert_pem"
                  rules={{ validate: (v, all) => !all.upload || v.trim() !== "" || "Paste the certificate or load the file." }}
                  render={({ field }) => (
                    <FormField
                      label="Certificate"
                      required
                      error={err("cert_pem")}
                      help="The certificate first, then the intermediate certificates (often called fullchain.pem)."
                    >
                      <PemInput value={field.value} onChange={field.onChange} placeholder="-----BEGIN CERTIFICATE-----" />
                    </FormField>
                  )}
                />
                <Controller
                  control={form.control}
                  name="key_pem"
                  rules={{ validate: (v, all) => !all.upload || v.trim() !== "" || "Paste the private key or load the file." }}
                  render={({ field }) => (
                    <FormField
                      label="Private key"
                      required
                      error={err("key_pem")}
                      help="The key that belongs to the certificate (often privkey.pem). It is stored encrypted and never shown again."
                    >
                      <PemInput secret value={field.value} onChange={field.onChange} placeholder="-----BEGIN PRIVATE KEY-----" />
                    </FormField>
                  )}
                />
              </>
            )}
          </Section>
        )}

      </fieldset>

      <ProblemAlert problem={mapped?.alert ?? null} fields={[]} />

      {!readOnly && (
        <div className="sticky bottom-0 z-10 -mx-4 flex flex-wrap items-center justify-end gap-2 border-t border-line bg-canvas/95 px-4 py-3 backdrop-blur sm:mx-0 sm:rounded-xl sm:border sm:bg-surface/95">
          <SharingProgress text={sharing} className="mr-auto" />
          {!sharing && (
            <p
              role="status"
              className={cn("mr-auto flex items-center gap-1.5 text-[13px]", checked ? "text-ok" : "hidden text-muted sm:flex")}
            >
              {checked ? (
                <>
                  <CircleCheck className="size-4" aria-hidden />
                  Looks good
                </>
              ) : (
                "Check tests the input without saving."
              )}
            </p>
          )}
          {cancel}
          <Button
            variant="secondary"
            pending={pending === "check"}
            disabled={pending !== null}
            onClick={(e) => {
              form.clearErrors();
              void run(true)(e);
            }}
          >
            Check
          </Button>
          <Button type="submit" pending={pending === "save"} disabled={pending !== null}>
            {id ? "Save certificate" : source === "acme" ? "Order certificate" : "Upload certificate"}
          </Button>
        </div>
      )}

      <DNSCredentialDialog
        open={addCred}
        onOpenChange={setAddCred}
        onSaved={(c) => form.setValue("dns_credential_id", c.id, { shouldValidate: true })}
      />
    </form>
  );
}
