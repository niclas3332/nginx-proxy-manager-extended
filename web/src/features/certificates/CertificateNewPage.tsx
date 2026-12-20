import { FileUp, ShieldCheck } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate } from "react-router";
import { PageHeader } from "../../components/PageHeader";
import { Button } from "../../components/ui/button";
import { RadioCards } from "../../components/ui/radio-cards";
import { toast } from "../../components/ui/toast";
import { useInstancePath, useListPath } from "../fleet/instance";
import { CertificateForm, type Source } from "./CertificateForm";
import { BackToCertificates } from "./parts";

const sources = [
  {
    value: "acme",
    title: "Let's Encrypt",
    icon: <ShieldCheck />,
    description: "Free certificate, ordered and renewed by npme. Trusted by every browser.",
  },
  {
    value: "custom",
    title: "Upload my own",
    icon: <FileUp />,
    description: "A certificate you already have, for example from your company's certificate authority. You renew it yourself.",
  },
];

export function CertificateNewPage() {
  const navigate = useNavigate();
  const path = useInstancePath();
  const listPath = useListPath();
  const [source, setSource] = useState<Source>("acme");
  return (
    <div className="max-w-3xl">
      <BackToCertificates />
      <PageHeader title="New certificate" description="A certificate lets a host answer over HTTPS, so browsers show the lock." />
      <RadioCards value={source} onValueChange={(v) => setSource(v as Source)} options={sources} aria-label="Where the certificate comes from" className="mb-5" />
      <CertificateForm
        key={source}
        source={source}
        cancel={
          <Button asChild variant="secondary">
            <Link to={listPath("/certificates")}>Cancel</Link>
          </Button>
        }
        onSaved={(c) => {
          toast({ title: source === "acme" ? "Certificate ordered" : "Certificate uploaded", description: c.name });
          navigate(path(`/certificates/${c.id}`), { replace: true });
        }}
      />
    </div>
  );
}
