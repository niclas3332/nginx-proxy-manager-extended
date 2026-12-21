import { Sparkles } from "lucide-react";
import { useMemo } from "react";
import { Controller } from "react-hook-form";
import { FormField } from "../../../components/FormField";
import { Button } from "../../../components/ui/button";
import { Select } from "../../../components/ui/select";
import { domainGroup } from "../../../lib/domainGroup";
import { suggestHoneypotName } from "../../rules/model";
import type { Certificate } from "../../../lib/certs";
import { useHosts } from "../api";
import { errorOf, Section, type HostFormApi } from "./fields";

const responses = [
  { value: "close", label: "Close connection", description: "nginx closes the connection without an answer." },
  { value: "not_found", label: "404 page", description: "Answers 404 Not Found." },
  { value: "it_works", label: "\u201cIt works\u201d page", description: "Answers 200 with a tiny default page, like a freshly installed server." },
];

const bans = [
  { value: "scanner", label: "Scanner block duration", description: "As long as an automatic block of the blocking rules, with longer blocks for repeat offenders." },
  { value: "forever", label: "Forever", description: "Until you unblock the address by hand." },
];

/**
 * The domains of the selected instance a honeypot name can go under: the registrable domains of its hosts and
 * certificates.
 */
function useOwnDomains(certificates: Certificate[]): string[] {
  const hosts = useHosts();
  return useMemo(() => {
    const names = [...(hosts.data ?? []).flatMap((h) => h.domains ?? []), ...certificates.flatMap((c) => c.domains ?? [])];
    return [...new Set(names.map((n) => domainGroup(n, "domain")).filter((d): d is string => d !== null && d.includes(".")))];
  }, [hosts.data, certificates]);
}

/** Kind honeypot: the answer, the ban length, a name suggestion and the DNS hint. */
export function HoneypotFields({ form, certificates }: { form: HostFormApi; certificates: Certificate[] }) {
  const own = useOwnDomains(certificates);
  const suggest = () => {
    const name = suggestHoneypotName(own);
    if (!name) return;
    const current = form.getValues("domains") ?? [];
    form.setValue("domains", [...current.filter((d) => d.trim() !== ""), name], { shouldDirty: true, shouldValidate: true });
    if (!form.getValues("name").trim()) form.setValue("name", `Honeypot ${name}`, { shouldDirty: true });
  };
  return (
    <Section
      title="Honeypot"
      description="Any request to these domains (except Let's Encrypt challenges) bans the address at once on all instances. Requests from addresses that are never blocked are only logged. Never link the name anywhere."
    >
      <div className="flex flex-wrap items-center gap-3">
        <Button type="button" variant="secondary" size="sm" onClick={suggest} disabled={own.length === 0}>
          <Sparkles className="size-3.5" aria-hidden />
          Suggest a name
        </Button>
        <p className="text-[13px] text-muted">
          {own.length === 0
            ? "No domain of yours is known yet: choose any name under a domain you own."
            : "Adds a random name such as vpn-qhxkzt under one of your domains, which looks worth a try to a scanner."}
        </p>
      </div>
      <p role="note" className="rounded-lg border border-line bg-raised/50 px-3.5 py-2.5 text-[13px]">
        Create an A/AAAA record for this name that points to this server. Do not proxy it through Cloudflare, or npme sees Cloudflare's address instead of the scanner's.
      </p>
      <div className="grid gap-5 sm:grid-cols-2">
        <Controller
          control={form.control}
          name="honeypot.response"
          render={({ field }) => (
            <FormField label="Response" error={errorOf(form, "honeypot.response")}>
              <Select value={field.value} onValueChange={field.onChange} options={responses} />
            </FormField>
          )}
        />
        <Controller
          control={form.control}
          name="honeypot.ban"
          render={({ field }) => (
            <FormField label="Ban for" error={errorOf(form, "honeypot.ban")}>
              <Select value={field.value} onValueChange={field.onChange} options={bans} />
            </FormField>
          )}
        />
      </div>
    </Section>
  );
}
