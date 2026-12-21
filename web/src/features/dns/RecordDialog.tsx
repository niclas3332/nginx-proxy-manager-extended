// Add or edit a DNS record (A, AAAA, CNAME, TXT). A record npme did not create is changed only after the user ticks
// that they mean it (confirm=true).
import { useState } from "react";
import { ProblemAlert } from "../../components/ProblemAlert";
import { FormField } from "../../components/FormField";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
import { Dialog, DialogClose, DialogContent, DialogFooter } from "../../components/ui/dialog";
import { Input } from "../../components/ui/input";
import { Select } from "../../components/ui/select";
import { Switch } from "../../components/ui/switch";
import { Textarea } from "../../components/ui/textarea";
import { toast } from "../../components/ui/toast";
import type { Problem } from "../../api/client";
import { toProblem } from "../../lib/problem";
import type { InstanceRef } from "../fleet/instance";
import type { Tagged } from "../fleet/lists";
import { createDNSRecord, updateDNSRecord, type DNSRecord, type DNSZone } from "./api";

/** A zone with the instance whose credential reaches it. */
export type ZoneChoice = DNSZone & { instance: InstanceRef; instanceName: string };

const types = ["A", "AAAA", "CNAME", "TXT"] as const;
type RecType = (typeof types)[number];

const ttls = [
  { value: "1", label: "Automatic" },
  { value: "60", label: "1 minute" },
  { value: "300", label: "5 minutes" },
  { value: "3600", label: "1 hour" },
  { value: "86400", label: "1 day" },
];

const contentHelp: Record<RecType, string> = {
  A: "An IPv4 address, for example 192.0.2.10.",
  AAAA: "An IPv6 address, for example 2001:db8::10.",
  CNAME: "The name this one points to, for example app.example.net.",
  TXT: "Any text up to 2048 characters (SPF, verification codes).",
};

function Form({
  zones,
  record,
  defaultZone,
  onDone,
}: {
  zones: ZoneChoice[];
  record?: Tagged<DNSRecord>;
  defaultZone?: string;
  onDone: () => void;
}) {
  const [zoneId, setZoneId] = useState(record?.zone_id ?? defaultZone ?? "");
  const zone = zones.find((z) => z.id === zoneId);
  const zoneName = record?.zone_name ?? zone?.name ?? "";
  const [type, setType] = useState<RecType>(((record?.type as RecType) ?? "A") as RecType);
  const [name, setName] = useState(record ? (record.name === record.zone_name ? "@" : record.name.slice(0, -(record.zone_name.length + 1)) || record.name) : "");
  const [content, setContent] = useState(record?.content ?? "");
  const [ttl, setTTL] = useState(String(record?.ttl && ttls.some((t) => t.value === String(record.ttl)) ? record.ttl : 1));
  const [proxied, setProxied] = useState(record?.proxied ?? false);
  const [confirm, setConfirm] = useState(false);
  const [pending, setPending] = useState(false);
  const [problem, setProblem] = useState<Problem | null>(null);
  const foreign = record !== undefined && !record.managed;
  const proxiable = type !== "TXT";

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setProblem(null);
    setPending(true);
    const body = { type, name: name.trim() || "@", content: content.trim(), ttl: Number(ttl), proxied: proxiable && proxied };
    try {
      if (record) {
        await updateDNSRecord({ instance: record._instance, zone: record.zone_id, id: record.id }, body, foreign && confirm);
        toast({ title: "DNS record saved", description: `${type} ${record.name}` });
      } else {
        if (!zone) return;
        const r = await createDNSRecord(zone.instance, zone.id, body);
        toast({ title: "DNS record created", description: `${r.type} ${r.name}` });
      }
      onDone();
    } catch (err) {
      setProblem(toProblem(err));
    } finally {
      setPending(false);
    }
  };

  return (
    <form onSubmit={submit} className="space-y-4" noValidate>
      {!record && (
        <FormField label="Zone" required>
          <Select
            value={zoneId}
            onValueChange={setZoneId}
            options={zones.map((z) => ({ value: z.id, label: z.name, description: z.credential_name }))}
            placeholder="Choose a zone"
          />
        </FormField>
      )}
      <div className="grid gap-4 sm:grid-cols-[8rem_1fr]">
        <FormField label="Type">
          <Select value={type} onValueChange={(v) => setType(v as RecType)} options={types.map((t) => ({ value: t, label: t }))} />
        </FormField>
        <FormField label="Name" help={zoneName ? `www, @ for ${zoneName} itself, or the full name` : undefined}>
          <Input mono value={name} onChange={(e) => setName(e.target.value)} placeholder="www" />
        </FormField>
      </div>
      <FormField label="Content" help={contentHelp[type]} required>
        {type === "TXT" ? (
          <Textarea mono rows={3} value={content} onChange={(e) => setContent(e.target.value)} />
        ) : (
          <Input mono value={content} onChange={(e) => setContent(e.target.value)} />
        )}
      </FormField>
      <div className="grid gap-4 sm:grid-cols-2">
        <FormField label="TTL" help={proxiable && proxied ? "Proxied records are always automatic." : undefined}>
          <Select value={proxiable && proxied ? "1" : ttl} onValueChange={setTTL} options={ttls} disabled={proxiable && proxied} />
        </FormField>
        {proxiable && (
          <div className="flex items-center gap-2 pt-7">
            <Switch id="dns-record-proxied" checked={proxied} onCheckedChange={setProxied} />
            <label htmlFor="dns-record-proxied" className="text-sm">
              Proxy through Cloudflare
            </label>
          </div>
        )}
      </div>
      {foreign && (
        <div className="flex items-start gap-2 rounded-lg border border-warn/40 bg-warn-soft px-3 py-2 text-[13px]">
          <Checkbox id="dns-record-confirm" checked={confirm} onCheckedChange={(c) => setConfirm(c === true)} className="mt-0.5" />
          <label htmlFor="dns-record-confirm">npme did not create this record. Change it anyway.</label>
        </div>
      )}
      <ProblemAlert problem={problem} />
      <DialogFooter>
        <DialogClose asChild>
          <Button variant="secondary" type="button">
            Cancel
          </Button>
        </DialogClose>
        <Button type="submit" pending={pending} disabled={(foreign && !confirm) || (!record && !zone) || !content.trim()}>
          {record ? "Save record" : "Create record"}
        </Button>
      </DialogFooter>
    </form>
  );
}

export function RecordDialog({
  open,
  onOpenChange,
  zones,
  record,
  defaultZone,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  zones: ZoneChoice[];
  record?: Tagged<DNSRecord>;
  defaultZone?: string;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent title={record ? `Edit ${record.type} record` : "Add DNS record"} description={record?.name} className="max-w-lg">
        {open && <Form key={record ? `${record.zone_id}|${record.id}` : "new"} zones={zones} record={record} defaultZone={defaultZone} onDone={() => onOpenChange(false)} />}
      </DialogContent>
    </Dialog>
  );
}
