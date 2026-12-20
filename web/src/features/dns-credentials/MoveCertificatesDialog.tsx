import { useState } from "react";
import type { Problem } from "../../api/client";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogFooter } from "../../components/ui/dialog";
import { Select } from "../../components/ui/select";
import { toast } from "../../components/ui/toast";
import { toProblem } from "../../lib/problem";
import { saveCertificate, type Certificate } from "../certificates/api";
import { useInstance } from "../fleet/instance";
import type { DNSCredential } from "./api";

const stateText = { ok: "works", invalid: "does not work", untested: "not tested" } as const;

/**
 * Switches every certificate of one DNS credential to another one, so the old credential can be deleted. It uses the
 * normal certificate update, one certificate after another: a new credential orders each certificate again (the current
 * one is served until the new one arrives). Stops at the first error and says how many were moved.
 */
export function MoveCertificatesDialog({
  credential,
  certs,
  credentials,
  providerName,
  onOpenChange,
}: {
  credential: DNSCredential | null;
  certs: Certificate[];
  credentials: DNSCredential[];
  providerName: (code: string) => string;
  onOpenChange: (o: boolean) => void;
}) {
  const inst = useInstance();
  const [target, setTarget] = useState("");
  const [pending, setPending] = useState(false);
  const [problem, setProblem] = useState<Problem | null>(null);
  const close = (o: boolean) => {
    if (!o) {
      setTarget("");
      setProblem(null);
    }
    onOpenChange(o);
  };
  const options = credentials
    .filter((c) => c.id !== credential?.id)
    .sort((a, b) => Number(a.check.state === "invalid") - Number(b.check.state === "invalid") || a.name.localeCompare(b.name))
    .map((c) => ({ value: c.id, label: c.name, description: `${providerName(c.provider)} · ${stateText[c.check.state]}` }));
  const chosen = credentials.find((c) => c.id === target);

  const move = async () => {
    if (!credential || !chosen) return;
    setPending(true);
    setProblem(null);
    let moved = 0;
    try {
      for (const c of certs) {
        await saveCertificate(
          {
            name: c.name,
            source: "acme",
            domains: c.domains ?? [],
            challenge: "dns",
            dns_credential_id: chosen.id,
            email: c.email ?? "",
            staging: c.staging,
            key_type: c.key_type || "ec256",
          },
          c.id,
          false,
          inst,
        );
        moved++;
      }
      toast({ title: `${moved} ${moved === 1 ? "certificate" : "certificates"} moved`, description: `Now using "${chosen.name}"` });
      close(false);
    } catch (e) {
      const p = toProblem(e);
      setProblem({ ...p, detail: `${moved} of ${certs.length} moved. ${p.detail ?? ""}`.trim() });
    } finally {
      setPending(false);
    }
  };

  return (
    <Dialog open={credential !== null} onOpenChange={close}>
      <DialogContent
        title={`Move certificates of "${credential?.name ?? ""}"`}
        description="Choose another DNS credential for every certificate that uses this one. npme orders each certificate again with the new login; the current certificates are served until then. Afterwards you can delete this credential."
        className="max-w-lg"
      >
        <form
          noValidate
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault();
            e.stopPropagation();
            void move();
          }}
        >
          <div>
            <p className="text-sm font-medium">Certificates ({certs.length})</p>
            <p className="mt-1 text-[13px] break-words text-muted">{certs.map((c) => c.name).join(", ")}</p>
          </div>
          <FormField
            label="New DNS credential"
            help={options.length === 0 ? "There is no other DNS credential yet: add one first." : "It must manage the DNS of all these domains."}
          >
            <Select value={target} onValueChange={setTarget} options={options} placeholder="Choose a DNS credential" />
          </FormField>
          {chosen?.check.state === "invalid" && (
            <p role="alert" className="text-[13px] text-danger">
              This login did not work at its last test either: the new orders would fail.
            </p>
          )}
          <ProblemAlert problem={problem} />
          <DialogFooter>
            <DialogClose asChild>
              <Button variant="secondary">Cancel</Button>
            </DialogClose>
            <Button type="submit" pending={pending} disabled={!chosen || certs.length === 0}>
              Move {certs.length} {certs.length === 1 ? "certificate" : "certificates"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
