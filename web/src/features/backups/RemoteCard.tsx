import { CloudDownload, PlugZap } from "lucide-react";
import { useState } from "react";
import { Controller, useForm, useWatch } from "react-hook-form";
import type { Problem } from "../../api/client";
import { EmptyState } from "../../components/EmptyState";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Checkbox } from "../../components/ui/checkbox";
import { fieldClass, Input } from "../../components/ui/input";
import { Select } from "../../components/ui/select";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { toast } from "../../components/ui/toast";
import { cn } from "../../lib/cn";
import { formatBytes, formatDateTime } from "../../lib/format";
import { fieldErrors, toProblem } from "../../lib/problem";
import { StaleNote, useStaleGuard } from "../../lib/useStaleGuard";
import { useInstance } from "../fleet/instance";
import { saveBackupSettings, testRemote, useFetchRemote, useRemoteBackups, type BackupSettingsOutput, type RemoteIn, type RemoteTestResult } from "./api";

type Remote = BackupSettingsOutput["settings"]["remote"];

type Values = {
  type: string;
  endpoint: string;
  region: string;
  bucket: string;
  prefix: string;
  access_key_id: string;
  path_style: boolean;
  insecure: boolean;
  host: string;
  port: string;
  user: string;
  path: string;
  host_key: string;
  secret_key: string;
  password: string;
  private_key: string;
};

const toValues = (r: Remote): Values => ({
  type: r.type,
  endpoint: r.endpoint ?? "",
  region: r.region ?? "",
  bucket: r.bucket ?? "",
  prefix: r.prefix ?? "",
  access_key_id: r.access_key_id ?? "",
  path_style: r.path_style ?? false,
  insecure: r.insecure ?? false,
  host: r.host ?? "",
  port: r.port ? String(r.port) : "",
  user: r.user ?? "",
  path: r.path ?? "",
  host_key: r.host_key ?? "",
  secret_key: "",
  password: "",
  private_key: "",
});

/** The request body: only the fields of the type; an empty secret field keeps the stored secret. */
function toRemote(v: Values): RemoteIn {
  const secret = (s: string) => (s.trim() === "" ? undefined : s);
  switch (v.type) {
    case "s3":
      return {
        type: "s3",
        endpoint: v.endpoint.trim(),
        region: v.region.trim(),
        bucket: v.bucket.trim(),
        prefix: v.prefix.trim(),
        access_key_id: v.access_key_id.trim(),
        path_style: v.path_style,
        insecure: v.insecure,
        secret_key: secret(v.secret_key),
      };
    case "sftp":
      return {
        type: "sftp",
        host: v.host.trim(),
        port: v.port.trim() === "" ? 0 : Number(v.port),
        user: v.user.trim(),
        path: v.path.trim(),
        host_key: v.host_key.trim(),
        password: secret(v.password),
        private_key: secret(v.private_key),
      };
  }
  return { type: "off" };
}

const types = [
  { value: "off", label: "Off" },
  { value: "s3", label: "S3 (any S3-compatible storage)" },
  { value: "sftp", label: "SFTP" },
];

const storedHint = (set: boolean) => (set ? "A value is stored. Leave empty to keep it." : undefined);

/** Where every successful manual or scheduled backup is copied to. */
function RemoteForm({ saved }: { saved: BackupSettingsOutput }) {
  const inst = useInstance();
  const r = saved.settings.remote;
  const form = useForm<Values>({ defaultValues: toValues(r) });
  const [problem, setProblem] = useState<Problem | null>(null);
  const [pending, setPending] = useState(false);
  const [testing, setTesting] = useState(false);
  const [test, setTest] = useState<RemoteTestResult | null>(null);
  const guard = useStaleGuard(form, JSON.stringify(toValues(r)), () => toValues(r), pending);
  const errors = problem ? fieldErrors(problem) : {};
  const type = useWatch({ control: form.control, name: "type" });
  const hostKey = useWatch({ control: form.control, name: "host_key" });

  const submit = form.handleSubmit(async (v) => {
    setProblem(null);
    setPending(true);
    try {
      const s = saved.settings;
      await saveBackupSettings({
        schedule: s.schedule,
        time: s.time,
        weekday: s.weekday,
        keep: s.keep,
        include_analytics: s.include_analytics,
        remote: toRemote(v),
      }, inst);
      form.reset({ ...v, secret_key: "", password: "", private_key: "" });
      toast({ title: "Remote target saved" });
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setPending(false);
    }
  });

  const runTest = async () => {
    setProblem(null);
    setTest(null);
    setTesting(true);
    try {
      setTest(await testRemote(toRemote(form.getValues()), inst));
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setTesting(false);
    }
  };

  const err = (name: string) => errors[`settings.remote.${name}`] ?? errors[`remote.${name}`];
  return (
    <form noValidate onSubmit={submit} className="space-y-4">
      {guard.stale && <StaleNote what="configuration" onReload={guard.reload} />}
      <FormField label="Target" className="max-w-sm">
        <Controller control={form.control} name="type" render={({ field }) => <Select value={field.value} onValueChange={field.onChange} options={types} />} />
      </FormField>
      {type === "s3" && (
        <div className="grid gap-4 sm:grid-cols-2">
          <FormField label="Endpoint" help="Host and optional port, without https://" error={err("endpoint")}>
            <Input mono placeholder="s3.example.com" {...form.register("endpoint")} />
          </FormField>
          <FormField label="Region" help="Empty: the endpoint's default." error={err("region")}>
            <Input mono {...form.register("region")} />
          </FormField>
          <FormField label="Bucket" help="Must exist." error={err("bucket")}>
            <Input mono {...form.register("bucket")} />
          </FormField>
          <FormField label="Prefix" help="Folder in the bucket, for example npme/. Use one prefix per npme instance: the keep count deletes old scheduled backups of every instance in it." error={err("prefix")}>
            <Input mono {...form.register("prefix")} />
          </FormField>
          <FormField label="Access key ID" error={err("access_key_id")}>
            <Input mono autoComplete="off" {...form.register("access_key_id")} />
          </FormField>
          <FormField label="Secret access key" help={storedHint(saved.remote_secrets.secret_key_set)} error={err("secret_key")}>
            <Input type="password" autoComplete="new-password" {...form.register("secret_key")} />
          </FormField>
          <Controller
            control={form.control}
            name="path_style"
            render={({ field }) => (
              <div className="flex items-center gap-2">
                <Checkbox id="remote-path-style" checked={field.value} onCheckedChange={(c) => field.onChange(c === true)} />
                <label htmlFor="remote-path-style" className="text-sm">
                  Path-style URLs (MinIO and most self-hosted servers)
                </label>
              </div>
            )}
          />
          <Controller
            control={form.control}
            name="insecure"
            render={({ field }) => (
              <div className="flex items-center gap-2">
                <Checkbox id="remote-insecure" checked={field.value} onCheckedChange={(c) => field.onChange(c === true)} />
                <label htmlFor="remote-insecure" className="text-sm">
                  Plain HTTP (only for a server in your own network)
                </label>
              </div>
            )}
          />
        </div>
      )}
      {type === "sftp" && (
        <div className="grid gap-4 sm:grid-cols-2">
          <FormField label="Host" error={err("host")}>
            <Input mono placeholder="backup.example.com" {...form.register("host")} />
          </FormField>
          <FormField label="Port" help="Empty: 22." error={err("port")}>
            <Input type="number" min={1} max={65535} {...form.register("port")} />
          </FormField>
          <FormField label="User" error={err("user")}>
            <Input mono autoComplete="off" {...form.register("user")} />
          </FormField>
          <FormField label="Folder" help="Created when missing. Use one folder per npme instance: the keep count deletes old scheduled backups of every instance in it." error={err("path")}>
            <Input mono placeholder="backups/npme" {...form.register("path")} />
          </FormField>
          <FormField label="Password" help={storedHint(saved.remote_secrets.password_set) ?? "Or use a private key."} error={err("password")}>
            <Input type="password" autoComplete="new-password" {...form.register("password")} />
          </FormField>
          <FormField label="Private key" help={storedHint(saved.remote_secrets.private_key_set) ?? "Unencrypted OpenSSH or PEM key."} error={err("private_key")}>
            <textarea rows={3} spellCheck={false} className={cn(fieldClass, "py-2 font-mono text-[12px]")} {...form.register("private_key")} />
          </FormField>
          <FormField
            label="Host key fingerprint"
            className="sm:col-span-2"
            help="Test the connection to see the server's key, compare it with the server, then trust it."
            error={err("host_key")}
          >
            <Input mono placeholder="SHA256:…" {...form.register("host_key")} />
          </FormField>
        </div>
      )}
      {test && (
        <div role="status" className={cn("space-y-1.5 rounded-lg border px-3.5 py-3 text-sm", test.ok ? "border-line bg-raised" : "border-warn/40 bg-warn-soft")}>
          <p>{test.ok ? `Connected. ${test.files} backup file${test.files === 1 ? "" : "s"} found.` : test.error}</p>
          {test.host_key && (
            <p className="break-all">
              Host key: <span className="font-mono text-[13px]">{test.host_key}</span>
            </p>
          )}
          {!test.ok && test.host_key && test.host_key !== hostKey.trim() && (
            <Button size="sm" variant="secondary" onClick={() => form.setValue("host_key", test.host_key, { shouldDirty: true })}>
              Trust this key
            </Button>
          )}
        </div>
      )}
      <ProblemAlert problem={problem} />
      <div className="flex flex-wrap items-center gap-2">
        <Button type="submit" pending={pending} disabled={!form.formState.isDirty || testing}>
          Save remote target
        </Button>
        {type !== "off" && (
          <Button variant="secondary" onClick={runTest} pending={testing} disabled={pending}>
            <PlugZap aria-hidden />
            Test connection
          </Button>
        )}
      </div>
    </form>
  );
}

/** Backups on the remote target, with "Download" to restore one of them like a local backup. */
function RemoteBackups() {
  const list = useRemoteBackups(true);
  const fetch = useFetchRemote();
  if (list.isPending) return <p className="text-sm text-muted">Loading the remote backups…</p>;
  if (list.isError) return <ProblemAlert problem={toProblem(list.error)} />;
  const { fetch: fs } = list.data;
  const backups = list.data.backups ?? [];
  return (
    <div className="space-y-3">
      {fs.state !== "none" && (
        <p role="status" className={cn("text-sm", fs.state === "failed" ? "text-danger" : "text-muted")}>
          {fs.state === "running" && <>Downloading {fs.name}…</>}
          {fs.state === "done" && <>Downloaded {fs.name}: it is in the list above and can be restored.</>}
          {fs.state === "failed" && (
            <>
              Download of {fs.name} failed: {fs.error}
            </>
          )}
        </p>
      )}
      <ProblemAlert problem={fetch.error ? toProblem(fetch.error) : null} />
      {backups.length === 0 ? (
        <EmptyState title="No remote backups" description="Backups appear here after the next successful backup." />
      ) : (
        <div className="overflow-x-auto">
          <Table>
            <THead>
              <TR>
                <TH>Name</TH>
                <TH>Written</TH>
                <TH className="text-right">Size</TH>
                <TH>
                  <span className="sr-only">Actions</span>
                </TH>
              </TR>
            </THead>
            <TBody>
              {backups.map((b) => (
                <TR key={b.name}>
                  <TD className="font-mono text-xs break-all">{b.name}</TD>
                  <TD className="whitespace-nowrap">{formatDateTime(b.mod_time)}</TD>
                  <TD className="text-right whitespace-nowrap tabular-nums">{formatBytes(b.size_bytes)}</TD>
                  <TD>
                    <div className="flex justify-end">
                      {b.local ? (
                        <Badge tone="neutral">Also local</Badge>
                      ) : (
                        <Button
                          variant="secondary"
                          size="sm"
                          disabled={fs.state === "running" || fetch.isPending}
                          onClick={() => fetch.mutate(b.name)}
                          aria-label={`Download ${b.name} to this instance`}
                        >
                          <CloudDownload aria-hidden />
                          Download to restore
                        </Button>
                      )}
                    </div>
                  </TD>
                </TR>
              ))}
            </TBody>
          </Table>
        </div>
      )}
    </div>
  );
}

/** The remote copy of one instance (its own server and secrets); instanceName names it under All. */
export function RemoteCard({ saved, instanceName }: { saved: BackupSettingsOutput; instanceName?: string }) {
  return (
    <Card>
      <CardHeader
        title={instanceName ? `Remote copy of ${instanceName}` : "Remote copy"}
        description="After every successful manual or scheduled backup npme uploads the file to S3 or SFTP. Scheduled backups follow the keep count there too. A failed upload keeps the local backup."
      />
      <CardContent className="space-y-6">
        <RemoteForm saved={saved} />
        {saved.settings.remote.type !== "off" && <RemoteBackups />}
      </CardContent>
    </Card>
  );
}
