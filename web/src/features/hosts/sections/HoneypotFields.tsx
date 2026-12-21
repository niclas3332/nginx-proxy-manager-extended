import { Sparkles } from "lucide-react";
import { useMemo } from "react";
import { Plus } from "lucide-react";
import { useState } from "react";
import { Controller, useWatch } from "react-hook-form";
import { Input } from "../../../components/ui/input";
import { useCan } from "../../auth/useMe";
import { useSites } from "../../sites/api";
import { NewSiteDialog } from "../../sites/NewSiteDialog";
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
  { value: "site", label: "Static site", description: "One of your sites, with 200 or an error status: the trap looks like a real website." },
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
  const response = useWatch({ control: form.control, name: "honeypot.response" });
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
        {response === "site" && <HoneypotSite form={form} />}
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

/** The site and status of a honeypot that answers with a static site (with "New site" inline). */
function HoneypotSite({ form }: { form: HostFormApi }) {
  const can = useCan();
  const sites = useSites();
  const [adding, setAdding] = useState(false);
  const siteId = useWatch({ control: form.control, name: "honeypot.site_id" });
  const options = (sites.data ?? [])
    .slice()
    .sort((a, b) => a.name.localeCompare(b.name))
    .map((s) => ({ value: s.id, label: s.name, description: s.active_version ? `Version #${s.active_version.number} live` : "Nothing live yet" }));
  if (siteId && sites.data && !options.some((o) => o.value === siteId)) options.push({ value: siteId, label: "Site not visible to you", description: siteId });
  return (
    <>
      <Controller
        control={form.control}
        name="honeypot.site_id"
        rules={{ validate: (v) => form.getValues("honeypot.response") !== "site" || v !== "" || "Choose a site." }}
        render={({ field }) => (
          <FormField label="Site" error={errorOf(form, "honeypot.site_id")} help="Every path answers the site's file of that path, else its index.html.">
            <Select
              value={field.value || undefined}
              onValueChange={field.onChange}
              options={options}
              placeholder={sites.isPending ? "Loading sites…" : options.length === 0 ? "No sites yet" : "Choose a site"}
            />
          </FormField>
        )}
      />
      <FormField label="Status" error={errorOf(form, "honeypot.status")} help="200, or 400 to 599 (not 444 or 499).">
        <Input
          type="number"
          inputMode="numeric"
          min={200}
          max={599}
          className="sm:max-w-40"
          {...form.register("honeypot.status", {
            validate: (v) => {
              if (form.getValues("honeypot.response") !== "site") return true;
              const n = Number(v);
              return n === 200 || (Number.isInteger(n) && n >= 400 && n <= 599 && n !== 444 && n !== 499) || "Enter 200 or a status from 400 to 599 (not 444 or 499).";
            },
          })}
        />
      </FormField>
      {can("sites:write", "site", "*") && (
        <div className="-mt-2 sm:col-span-2">
          <Button type="button" variant="ghost" size="sm" onClick={() => setAdding(true)}>
            <Plus aria-hidden />
            New site
          </Button>
        </div>
      )}
      <NewSiteDialog open={adding} onOpenChange={setAdding} onCreated={(s) => form.setValue("honeypot.site_id", s.id, { shouldDirty: true, shouldValidate: true })} />
    </>
  );
}
