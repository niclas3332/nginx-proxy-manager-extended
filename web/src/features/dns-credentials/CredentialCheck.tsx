import { useState } from "react";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogFooter } from "../../components/ui/dialog";
import { Input } from "../../components/ui/input";
import { formatDateTime } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useTestDNSCredential, type DNSCredential, type DNSCredentialCheck } from "./api";

const labels = { ok: "OK", invalid: "Invalid", untested: "Not tested" } as const;
const tones = { ok: "ok", invalid: "danger", untested: "neutral" } as const;

/** State of the last real test (a record created and removed with the provider). */
export function CheckBadge({ check }: { check: DNSCredentialCheck }) {
  return (
    <Badge tone={tones[check.state]} dot>
      {labels[check.state]}
    </Badge>
  );
}

/** Badge plus the error and the time of the last test, as text. */
export function CheckSummary({ check }: { check: DNSCredentialCheck }) {
  return (
    <span className="block">
      <CheckBadge check={check} />
      {check.error && (
        <span className={`mt-1 block text-xs break-words ${check.state === "invalid" ? "text-danger" : "text-muted"}`} title={check.error}>
          {check.error}
        </span>
      )}
      {check.checked_at && (
        <span className="mt-0.5 block text-xs text-muted">
          {check.state === "untested" ? "Checked" : "Tested"} {formatDateTime(check.checked_at)}
          {check.domain && ` with ${check.domain}`}
        </span>
      )}
    </span>
  );
}

/** Runs a test now: creates and removes _acme-challenge.<domain> with the stored values. */
export function TestCredentialDialog({ credential, onOpenChange }: { credential: DNSCredential | null; onOpenChange: (o: boolean) => void }) {
  const test = useTestDNSCredential();
  const [domain, setDomain] = useState("");
  const [result, setResult] = useState<DNSCredentialCheck | null>(null);
  const close = (o: boolean) => {
    if (!o) {
      setDomain("");
      setResult(null);
      test.reset();
    }
    onOpenChange(o);
  };
  return (
    <Dialog open={credential !== null} onOpenChange={close}>
      <DialogContent
        title={`Test "${credential?.name ?? ""}"`}
        description="npme creates a test TXT record _acme-challenge.<domain> with the stored values and removes it again. This takes up to a minute."
        className="max-w-md"
      >
        <form
          noValidate
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault();
            e.stopPropagation();
            if (!credential) return;
            setResult(null);
            test.mutate({ id: credential.id, domain }, { onSuccess: setResult });
          }}
        >
          <FormField
            label="Domain"
            help="A domain whose DNS this provider hosts. Empty: the first domain of a certificate that uses this credential."
          >
            <Input value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="example.com" spellCheck={false} mono autoFocus />
          </FormField>
          {result && <CheckSummary check={result} />}
          <ProblemAlert problem={test.error ? toProblem(test.error) : null} />
          <DialogFooter>
            <DialogClose asChild>
              <Button variant="secondary">Close</Button>
            </DialogClose>
            <Button type="submit" pending={test.isPending}>
              Test now
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
