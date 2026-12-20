import { ArrowLeft, LoaderCircle } from "lucide-react";
import { Link } from "react-router";
import { Badge, type BadgeTone } from "../../components/ui/badge";
import { certState, type Certificate, type CertState } from "../../lib/certs";
import { useListPath } from "../fleet/instance";

export const stateMeta: Record<CertState, { tone: BadgeTone; label: string }> = {
  valid: { tone: "ok", label: "Valid" },
  expiring: { tone: "warn", label: "Expires soon" },
  expired: { tone: "danger", label: "Expired" },
  pending: { tone: "accent", label: "Ordering" },
  failed: { tone: "danger", label: "Failed" },
};

/** State of a certificate; a pending order shows a spinner (the page polls until it ends). */
export function CertStateBadge({ cert, now }: { cert: Certificate; now: number }) {
  const s = certState(cert, now);
  const { tone, label } = stateMeta[s];
  return (
    <Badge tone={tone} dot={s !== "pending"}>
      {s === "pending" && <LoaderCircle className="size-3 animate-spin motion-reduce:animate-none" aria-hidden />}
      {label}
    </Badge>
  );
}

/** "Let's Encrypt" or "Uploaded", plus a "Test" badge for staging certificates (not trusted by browsers). */
export function SourceLabel({ cert }: { cert: Certificate }) {
  return (
    <span className="inline-flex flex-wrap items-center gap-1.5">
      {cert.source === "acme" ? "Let's Encrypt" : "Uploaded"}
      {cert.staging && (
        <Badge tone="warn" title="Test certificate: browsers show a warning">
          Test
        </Badge>
      )}
    </span>
  );
}

export function BackToCertificates() {
  const listPath = useListPath();
  return (
    <Link to={listPath("/certificates")} className="mb-3 inline-flex items-center gap-1.5 rounded text-sm text-muted hover:text-ink">
      <ArrowLeft className="size-4" aria-hidden />
      Certificates
    </Link>
  );
}
