import { Plus } from "lucide-react";
import { useState } from "react";
import { clientFor, unwrap, type Problem } from "../../api/client";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { RadioCards } from "../../components/ui/radio-cards";
import { Select } from "../../components/ui/select";
import { SkeletonRows } from "../../components/ui/skeleton";
import { toProblem } from "../../lib/problem";
import { saveCertificate } from "../certificates/api";
import { DNSCredentialDialog } from "../dns-credentials/DNSCredentialDialog";
import { useDNSCredentials, useDNSProviders } from "../dns-credentials/api";
import { ProviderPicker } from "../dns-credentials/ProviderPicker";
import { useInstance } from "../fleet/instance";
import { useUpdateWizard, type Wizard } from "./api";
import { StepCard } from "./StepCard";

type Reach = "yes" | "no";

/**
 * Step 3: order a Let's Encrypt certificate for the admin domain. Port 80 reachable → HTTP challenge; else the DNS
 * challenge through the user's DNS provider. redo ("Use DNS instead" after a failed order): the existing certificate
 * is changed in place, so the admin host keeps using it.
 */
export function StepCertificate({
  wizard,
  redo,
  onDone,
  onCancel,
  onChangeDomain,
}: {
  wizard: Wizard;
  redo: boolean;
  onDone: () => void;
  onCancel: () => void;
  onChangeDomain: () => void;
}) {
  const domain = wizard.domain;
  const inst = useInstance();
  const [reach, setReach] = useState<Reach | "">(redo ? "no" : "");
  const [provider, setProvider] = useState("");
  const [credId, setCredId] = useState("");
  const [email, setEmail] = useState("");
  const [addCred, setAddCred] = useState(false);
  const [problem, setProblem] = useState<Problem | null>(null);
  const [pending, setPending] = useState(false);
  // Certificate saved, but storing it in the wizard failed: a retry only repeats the wizard update.
  const [savedId, setSavedId] = useState<string | null>(null);
  const providers = useDNSProviders();
  const creds = useDNSCredentials();
  const update = useUpdateWizard();
  const providerName = providers.data?.find((p) => p.code === provider)?.name ?? provider;
  const matching = (creds.data ?? []).filter((c) => c.provider === provider);

  const create = async () => {
    setProblem(null);
    const dns = reach === "no";
    if (!savedId && dns && !credId) {
      setProblem({ status: 0, code: "invalid_input", detail: "Choose or add the login of your DNS provider." });
      return;
    }
    setPending(true);
    try {
      let id: string;
      if (savedId) {
        id = savedId;
      } else if (redo && wizard.certificate) {
        // Keep everything of the existing certificate; only the challenge changes. A new order starts.
        const c = unwrap(await clientFor(inst).GET("/api/v1/certificates/{id}", { params: { path: { id: wizard.certificate.id } } })).certificate;
        const r = await saveCertificate(
          {
            name: c.name,
            source: "acme",
            domains: c.domains ?? [domain],
            challenge: dns ? "dns" : "http",
            ...(dns ? { dns_credential_id: credId } : {}),
            email: email.trim() || c.email || "",
            staging: c.staging,
            key_type: c.key_type || "ec256",
          },
          c.id,
          false,
          inst,
        );
        id = r.certificate.id;
      } else {
        const r = await saveCertificate(
          {
            name: `Admin ${domain}`,
            source: "acme",
            domains: [domain],
            challenge: dns ? "dns" : "http",
            ...(dns ? { dns_credential_id: credId } : {}),
            ...(email.trim() ? { email: email.trim() } : {}),
          },
          undefined,
          false,
          inst,
        );
        id = r.certificate.id;
      }
      setSavedId(id);
      await update.mutateAsync({ status: "in_progress", certificate_id: id });
      onDone();
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setPending(false);
    }
  };

  return (
    <StepCard
      title="Certificate"
      why="A certificate from Let's Encrypt makes your browser trust npme on your domain (the lock in the address bar). It is free and npme renews it by itself."
    >
      <p className="text-sm">
        Domain: <span className="font-mono text-[13px]">{domain}</span>
        <Button variant="ghost" size="sm" className="ml-2" onClick={onChangeDomain}>
          Change domain
        </Button>
      </p>

      <FormField label={`Can the internet reach this server on port 80 for ${domain}?`}>
        <RadioCards
          value={reach}
          onValueChange={(v) => setReach(v as Reach)}
          options={[
            {
              value: "yes",
              title: "Yes",
              description: "The domain points to your public IP address and your router forwards port 80 to this server. Let's Encrypt checks the domain through it.",
            },
            {
              value: "no",
              title: "No or not sure",
              description: "npme proves that you own the domain through your DNS provider instead. This also works when the internet cannot reach this server.",
            },
          ]}
        />
      </FormField>

      {reach === "no" && (
        <FormField label="Who manages your DNS?" help="The company where you edit the DNS records of your domain, often where you bought it.">
          {providers.isPending ? (
            <SkeletonRows rows={3} />
          ) : providers.isError ? (
            <ProblemAlert problem={toProblem(providers.error)} />
          ) : (
            <ProviderPicker
              providers={providers.data}
              value={provider}
              onChange={(code) => {
                setProvider(code);
                setCredId((creds.data ?? []).find((c) => c.provider === code)?.id ?? "");
              }}
            />
          )}
        </FormField>
      )}

      {reach === "no" && provider && (
        <div className="flex flex-col gap-2 sm:flex-row sm:items-start">
          {matching.length > 0 ? (
            <FormField label={`Login for ${providerName}`} className="min-w-0 flex-1" help="The DNS credential npme uses to create the temporary record.">
              <Select value={credId} onValueChange={setCredId} options={matching.map((c) => ({ value: c.id, label: c.name }))} placeholder="Choose a DNS credential" />
            </FormField>
          ) : (
            <p className="min-w-0 flex-1 text-sm text-muted">
              npme needs an API login of {providerName} to create a temporary DNS record. The setup guide in the next window says where to get it.
            </p>
          )}
          <Button variant="secondary" className={matching.length > 0 ? "sm:mt-7" : undefined} onClick={() => setAddCred(true)}>
            <Plus aria-hidden />
            Add DNS credential
          </Button>
        </div>
      )}

      {reach !== "" && (
        <FormField label="Email" help="Optional. Let's Encrypt may write here about problems with your certificate. npme renews it by itself.">
          <Input type="email" autoComplete="email" placeholder="admin@example.com" value={email} onChange={(e) => setEmail(e.target.value)} />
        </FormField>
      )}

      <ProblemAlert problem={problem} />
      {reach !== "" && (
        <div className="flex flex-wrap gap-2 border-t border-line pt-4">
          <Button pending={pending} onClick={() => void create()}>
            Create certificate
          </Button>
          {redo && (
            <Button variant="secondary" onClick={onCancel}>
              Cancel
            </Button>
          )}
        </div>
      )}

      <DNSCredentialDialog
        open={addCred}
        onOpenChange={setAddCred}
        provider={provider}
        onSaved={(c) => {
          setProvider(c.provider);
          setCredId(c.id);
        }}
      />
    </StepCard>
  );
}
