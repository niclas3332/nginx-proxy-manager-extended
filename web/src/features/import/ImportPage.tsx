import { ChevronRight, CircleCheck, TriangleAlert } from "lucide-react";
import { useId, useMemo, useState, type FormEvent, type ReactNode } from "react";
import { Link } from "react-router";
import type { Problem } from "../../api/client";
import type { components } from "../../api/schema";
import { ChangePreviewDialog } from "../../components/ChangePreviewDialog";
import { CodeBlock } from "../../components/CodeBlock";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { DiffView } from "../../components/DiffView";
import { FormField } from "../../components/FormField";
import { PageHeader } from "../../components/PageHeader";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { Select } from "../../components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { Textarea } from "../../components/ui/textarea";
import { toast } from "../../components/ui/toast";
import { cn } from "../../lib/cn";
import { formatBytes, formatRelative } from "../../lib/format";
import { problemCode, toProblem } from "../../lib/problem";
import { savedButNotLoaded } from "../../lib/useDryRunSave";
import {
  openNPMImportDatabase,
  openNPMImportPath,
  runNPMImport,
  setImportSession,
  uploadNPMImport,
  useDiscardNPMImport,
  useNPMImport,
  type ImportRunResult,
  type ImportSession,
  type NPMDatabaseInput,
  type NPMImport,
} from "./api";
import { HistoryImport } from "./HistoryImport";
import { ImportItems, kinds } from "./ImportItems";
import { NPMApiSource } from "./NPMApiSource";
import { InstanceProvider, useInstance, useListPath, type InstanceRef } from "../fleet/instance";
import { useFleetInstances, useSelection } from "../fleet/lists";
import { RunsOnField, useSelectedRemote } from "../fleet/RunsOn";

const maxUpload = 256 * 1024 * 1024;
const exportCommand = "tar czf npm-export.tar.gz --exclude=data/logs data letsencrypt";

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** Error of an import request for display; import_busy gets a plain message. */
function importProblem(e: unknown): Problem {
  if (problemCode(e) === "import_busy") return { status: 409, code: "import_busy", detail: "Another import is running. Try again in a moment." };
  return toProblem(e);
}

/** The session ended on the server (one hour, or another tab imported or discarded it): back to the Source step. */
function sessionEnded(instance: InstanceRef) {
  toast({ tone: "danger", title: "The import session has ended", description: "Sessions end after one hour. Open the NPM data again." });
  setImportSession(null, instance);
}

/** check.problem as the client's Problem type (the schema has status and errors optional). */
function asProblem(p: components["schemas"]["Problem"]): Problem {
  return {
    status: p.status ?? 0,
    code: p.code,
    title: p.title,
    detail: p.detail,
    hint: p.hint,
    errors: p.errors?.map((e) => ({ message: e.message ?? "", location: e.location })),
  };
}

const steps = ["Source", "Review", "Preview", "Done"];

function Steps({ current }: { current: number }) {
  return (
    <ol className="mb-6 flex flex-wrap items-center gap-x-2 gap-y-1 text-[13px]" aria-label="Import steps">
      {steps.map((s, i) => (
        <li key={s} aria-current={i === current ? "step" : undefined} className={cn("flex items-center gap-2", i === current ? "font-medium text-ink" : "text-muted")}>
          <span
            className={cn(
              "grid size-5 place-items-center rounded-full text-[11px] tabular-nums",
              i < current ? "bg-accent-soft text-accent" : i === current ? "bg-accent text-accent-ink" : "bg-raised",
            )}
            aria-hidden
          >
            {i + 1}
          </span>
          {s}
          {i < steps.length - 1 && <ChevronRight className="size-3.5 text-muted" aria-hidden />}
        </li>
      ))}
    </ol>
  );
}

type SourceKind = "upload" | "path" | "database" | "api";

// ---------------------------------------------------------------- Source

function UploadCard({ busy, onOpen, problem }: { busy: SourceKind | null; onOpen: (fn: () => Promise<unknown>) => void; problem: Problem | null }) {
  const inst = useInstance();
  const id = useId();
  const [file, setFile] = useState<File | null>(null);
  const [tooBig, setTooBig] = useState(false);
  const uploading = busy === "upload";
  return (
    <Card>
      <CardHeader title="Upload archive" description="A backup of NPM's data and letsencrypt folders. Nothing of it stays on disk." />
      <CardContent className="space-y-4">
        <div className="space-y-1.5">
          <p className="text-sm">Create the archive on the NPM machine:</p>
          <CodeBlock text={exportCommand} copy />
          <p className="text-[13px] text-muted">Run it in the folder that holds NPM's data and letsencrypt folders. At most 256 MiB.</p>
        </div>
        <form
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault();
            if (!file) return;
            if (file.size > maxUpload) {
              setTooBig(true);
              return;
            }
            onOpen(() => uploadNPMImport(file, inst));
          }}
        >
          <div>
            <label htmlFor={id} className="mb-1.5 block text-sm font-medium">
              Archive (.tar.gz, .tgz, .tar or .zip)
            </label>
            <input
              id={id}
              type="file"
              accept=".tar.gz,.tgz,.tar,.zip"
              disabled={busy !== null}
              onChange={(e) => {
                setFile(e.target.files?.[0] ?? null);
                setTooBig(false);
              }}
              className="block w-full text-sm text-muted file:mr-3 file:h-9 file:rounded-md file:border file:border-line file:bg-surface file:px-3.5 file:text-sm file:font-medium file:text-ink hover:file:bg-raised disabled:opacity-60"
            />
          </div>
          {uploading && file && (
            <p role="status" className="text-[13px] text-muted">
              Uploading {file.name} ({formatBytes(file.size)}). npme then reads the data and checks it with nginx; this can take a minute.
            </p>
          )}
          <ProblemAlert
            problem={
              tooBig
                ? { status: 413, code: "body_too_large", detail: "The archive is larger than 256 MiB.", hint: `Leave out data/logs: ${exportCommand}` }
                : problem
            }
          />
          <Button type="submit" disabled={!file || busy !== null} pending={uploading}>
            Upload and check
          </Button>
        </form>
        <p className="flex gap-2 border-t border-line pt-3 text-[13px] text-muted">
          <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden />
          Stop NPM first, or use an archive: a copy of a running NPM database may miss the last changes.
        </p>
      </CardContent>
    </Card>
  );
}

function FolderCard({ root, busy, onOpen, problem }: { root: string; busy: SourceKind | null; onOpen: (fn: () => Promise<unknown>) => void; problem: Problem | null }) {
  const inst = useInstance();
  const [sub, setSub] = useState("");
  return (
    <Card>
      <CardHeader title="Server folder" description="NPM's folders, mounted read-only into the npme container." />
      <CardContent>
        <form
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault();
            onOpen(() => openNPMImportPath(sub.trim(), inst));
          }}
        >
          <p className="text-sm">
            Mounted at <span className="font-mono text-[13px] break-all">{root}</span>
          </p>
          <FormField label="Sub-folder" help={`A folder below ${root} that holds NPM's data and letsencrypt folders. Leave it empty for ${root} itself.`}>
            <Input mono value={sub} onChange={(e) => setSub(e.target.value)} placeholder="npm" maxLength={512} disabled={busy !== null} />
          </FormField>
          <ProblemAlert problem={problem} />
          <Button type="submit" disabled={busy !== null} pending={busy === "path"}>
            Open folder
          </Button>
        </form>
      </CardContent>
    </Card>
  );
}

const engines = [
  { value: "mysql", label: "MySQL or MariaDB" },
  { value: "postgres", label: "PostgreSQL" },
];
const defaultPort: Record<string, string> = { mysql: "3306", postgres: "5432" };

// "auto" = no tls field: off for a private address, verify otherwise (decided by the server).
const tlsModes = [
  { value: "auto", label: "Automatic", description: "Off for a private address or a container name, checked TLS otherwise." },
  { value: "off", label: "Off", description: "MySQL without TLS; PostgreSQL tries TLS without checking it." },
  { value: "verify", label: "TLS, checked", description: "The server certificate must be trusted by the system and match the host." },
  { value: "ca", label: "TLS with my CA", description: "The server certificate must be signed by the CA you paste below." },
  { value: "skip_verify", label: "TLS, not checked (insecure)", description: "Encrypted, but anyone on the network path could pretend to be the server." },
];
const maxCAPEM = 64 * 1024;

function DatabaseCard({
  highlight,
  busy,
  onOpen,
  problem,
}: {
  highlight: boolean;
  busy: SourceKind | null;
  onOpen: (fn: () => Promise<unknown>) => void;
  problem: Problem | null;
}) {
  const inst = useInstance();
  // The password lives only in this state; it is sent once and never cached.
  const [v, setV] = useState({ engine: "mysql" as NPMDatabaseInput["engine"], host: "", port: "3306", user: "", password: "", name: "", tls: "auto", ca: "" });
  const [errors, setErrors] = useState<{ host?: string; port?: string; ca?: string }>({});
  const set = (k: keyof typeof v) => (e: { target: { value: string } }) => setV((o) => ({ ...o, [k]: e.target.value }));

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const port = Number(v.port);
    const errs = {
      host: v.host.trim() ? undefined : "Enter the host name or address of the database server.",
      port: Number.isInteger(port) && port >= 1 && port <= 65535 ? undefined : "Enter a port from 1 to 65535.",
      ca:
        v.tls !== "ca"
          ? undefined
          : !v.ca.includes("-----BEGIN CERTIFICATE-----")
            ? "Paste the CA certificate in PEM (-----BEGIN CERTIFICATE----- …)."
            : v.ca.length > maxCAPEM
              ? "The CA certificate must be at most 64 KiB."
              : undefined,
    };
    setErrors(errs);
    if (errs.host || errs.port || errs.ca) return;
    const tls = v.tls === "auto" ? undefined : (v.tls as NPMDatabaseInput["tls"]);
    onOpen(() =>
      openNPMImportDatabase({
        engine: v.engine,
        host: v.host.trim(),
        port,
        user: v.user,
        password: v.password,
        name: v.name.trim(),
        tls,
        ca_pem: v.tls === "ca" ? v.ca : undefined,
      }, inst),
    );
  };

  return (
    <Card className={cn(highlight && "border-accent ring-2 ring-accent/25")}>
      <CardHeader
        title="NPM database (MySQL/MariaDB or PostgreSQL)"
        description="Only needed when NPM keeps its data in MySQL/MariaDB or PostgreSQL instead of database.sqlite. npme reads it without changing it; the password is used for this connection only."
      />
      <CardContent>
        <form noValidate onSubmit={submit} className="space-y-4">
          {highlight && (
            <p className="rounded-lg bg-accent-soft px-3 py-2.5 text-[13px]">
              The data has no database.sqlite. Open NPM's database to continue; the certificate files already read are kept.
            </p>
          )}
          <fieldset disabled={busy !== null} className="grid min-w-0 gap-4 sm:grid-cols-2">
            <FormField label="Engine">
              <Select
                value={v.engine}
                onValueChange={(engine) =>
                  setV((o) => ({ ...o, engine: engine as NPMDatabaseInput["engine"], port: !o.port || o.port === defaultPort[o.engine] ? defaultPort[engine] : o.port }))
                }
                options={engines}
                disabled={busy !== null}
              />
            </FormField>
            <div className="grid grid-cols-[1fr_6.5rem] gap-3">
              <FormField label="Host" required error={errors.host}>
                <Input mono value={v.host} onChange={set("host")} placeholder="db" autoComplete="off" />
              </FormField>
              <FormField label="Port" required error={errors.port}>
                <Input mono inputMode="numeric" value={v.port} onChange={set("port")} />
              </FormField>
            </div>
            <FormField label="User">
              <Input value={v.user} onChange={set("user")} placeholder="npm" autoComplete="off" />
            </FormField>
            <FormField label="Password">
              <Input type="password" value={v.password} onChange={set("password")} autoComplete="off" />
            </FormField>
            <FormField label="Database name">
              <Input mono value={v.name} onChange={set("name")} placeholder="npm" autoComplete="off" />
            </FormField>
            <FormField label="TLS" help="How npme encrypts the connection to the database server.">
              <Select value={v.tls} onValueChange={(tls) => setV((o) => ({ ...o, tls }))} options={tlsModes} disabled={busy !== null} />
            </FormField>
            {v.tls === "ca" && (
              <FormField
                label="CA certificate (PEM)"
                required
                error={errors.ca}
                help="The certificate of the CA that signed the database server's certificate. Used for this connection only."
                className="sm:col-span-2"
              >
                <Textarea mono rows={6} value={v.ca} onChange={set("ca")} placeholder="-----BEGIN CERTIFICATE-----" />
              </FormField>
            )}
            {v.tls === "skip_verify" && (
              <p className="flex gap-2 text-[13px] text-warn sm:col-span-2">
                <TriangleAlert className="mt-0.5 size-4 shrink-0" aria-hidden />
                Insecure: the connection is encrypted, but npme does not check who answers. Use it only on a network you trust.
              </p>
            )}
          </fieldset>
          <ProblemAlert problem={problem} />
          <Button type="submit" disabled={busy !== null} pending={busy === "database"}>
            Open database
          </Button>
        </form>
      </CardContent>
    </Card>
  );
}

function DiscardButton({ label = "Discard" }: { label?: string }) {
  const discard = useDiscardNPMImport();
  return (
    <ConfirmDialog
      trigger={<Button variant="secondary">{label}</Button>}
      title="Discard this import?"
      description="npme forgets the NPM data it read. Nothing has been imported yet."
      confirmLabel="Discard"
      destructive
      pending={discard.isPending}
      problem={discard.error ? importProblem(discard.error) : null}
      onConfirm={() => discard.mutateAsync()}
    />
  );
}

function SourceStep({ data }: { data: NPMImport }) {
  const [busy, setBusy] = useState<SourceKind | null>(null);
  const [failed, setFailed] = useState<{ source: SourceKind; problem: Problem } | null>(null);
  const session = data.session;
  const needsDB = Boolean(session?.needs_database);

  const open = (source: SourceKind) => async (fn: () => Promise<unknown>) => {
    setBusy(source);
    setFailed(null);
    try {
      await fn();
    } catch (e) {
      setFailed({ source, problem: importProblem(e) });
    } finally {
      setBusy(null);
    }
  };
  const problemOf = (s: SourceKind) => (failed?.source === s ? failed.problem : null);

  return (
    <>
      <Steps current={0} />
      <div className="space-y-6">
        {session && needsDB && (
          <Card>
            <CardHeader
              title="Certificate files read, database missing"
              description={`Found: ${foundText(session)}. Open NPM's database below, or discard and start again.`}
              actions={<DiscardButton />}
            />
          </Card>
        )}
        <div className={cn("grid grid-cols-1 gap-6", data.path_source.available && "lg:grid-cols-2")}>
          <UploadCard busy={busy} onOpen={open("upload")} problem={problemOf("upload")} />
          {data.path_source.available && <FolderCard root={data.path_source.path} busy={busy} onOpen={open("path")} problem={problemOf("path")} />}
        </div>
        <NPMApiSource busy={busy} onOpen={open("api")} problem={problemOf("api")} />
        <DatabaseCard highlight={needsDB} busy={busy} onOpen={open("database")} problem={problemOf("database")} />
      </div>
    </>
  );
}

// ---------------------------------------------------------------- Review and Preview

const sourceLabel: Record<string, string> = { upload: "Uploaded archive", path: "Server folder", database: "NPM database", api: "NPM API" };
const databaseLabel: Record<string, string> = { sqlite: "SQLite", mysql: "MySQL/MariaDB", postgres: "PostgreSQL" };

function foundText(s: ImportSession): string {
  const parts = [
    s.found.database ? `${databaseLabel[s.found.database] ?? s.found.database} database` : "",
    s.found.letsencrypt ? "letsencrypt folder" : "",
    s.found.custom_ssl ? "custom_ssl folder" : "",
  ].filter(Boolean);
  return parts.length ? parts.join(", ") : "nothing";
}

function countsText(c: ImportRunResult["counts"]): string {
  const parts = [
    c.hosts && plural(c.hosts, "host"),
    c.access_lists && plural(c.access_lists, "access list"),
    c.certificates && plural(c.certificates, "certificate"),
    c.dns_credentials && plural(c.dns_credentials, "DNS credential"),
  ].filter(Boolean) as string[];
  if (parts.length === 0) return "Nothing new is created.";
  const list = parts.length > 1 ? `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}` : parts[0];
  return `Creates ${list}.`;
}

function CheckCard({ check }: { check: ImportSession["check"] }) {
  const [showDiff, setShowDiff] = useState(false);
  return (
    <Card>
      <CardHeader title="nginx check" description="npme tested every new item (the default selection) with nginx, without saving anything." />
      <CardContent className="space-y-3">
        {check.ok ? (
          <>
            <p className="flex items-center gap-2 text-sm font-medium">
              <CircleCheck className="size-4 shrink-0 text-ok" aria-hidden />
              nginx accepts the configuration
            </p>
            <Button variant="ghost" size="sm" onClick={() => setShowDiff((o) => !o)} aria-expanded={showDiff}>
              <ChevronRight className={cn("transition-transform", showDiff && "rotate-90")} aria-hidden />
              {showDiff ? "Hide nginx changes" : "Show nginx changes"}
            </Button>
            {showDiff && <DiffView diff={check.diff} />}
          </>
        ) : check.problem ? (
          <ProblemAlert problem={asProblem(check.problem)} />
        ) : (
          <p className="text-sm text-muted">The check did not finish. Preview the import to test your selection.</p>
        )}
      </CardContent>
    </Card>
  );
}

type Preview = { result: ImportRunResult; selection: string[] };

function ReviewStep({ session, onDone }: { session: ImportSession; onDone: (d: Done) => void }) {
  const inst = useInstance();
  const items = useMemo(() => session.items ?? [], [session.items]);
  const names = useMemo(() => new Map(items.map((i) => [i.key, i.name])), [items]);
  const [selected, setSelected] = useState(() => new Set(session.default_selection ?? []));
  const [tab, setTab] = useState("all");
  const [preview, setPreview] = useState<Preview | null>(null);
  const [pending, setPending] = useState(false);
  const [problem, setProblem] = useState<Problem | null>(null);

  const selection = items.filter((i) => selected.has(i.key)).map((i) => i.key);
  const s = session.summary;
  const tabs = [{ kind: "all", label: "All", list: items }, ...kinds.map((k) => ({ ...k, list: items.filter((i) => i.kind === k.kind) }))].filter(
    (t) => t.kind === "all" || t.list.length > 0,
  );

  const select = (keys: string[], on: boolean) =>
    setSelected((old) => {
      const next = new Set(old);
      for (const k of keys) {
        if (on) next.add(k);
        else next.delete(k);
      }
      return next;
    });

  const fail = (e: unknown) => {
    if (problemCode(e) === "import_session_missing") sessionEnded(inst);
    else setProblem(importProblem(e));
  };

  const runPreview = async () => {
    setPending(true);
    setProblem(null);
    try {
      const result = await runNPMImport({ session_id: session.id, selection }, true, inst);
      setPreview({ result, selection });
    } catch (e) {
      fail(e);
    } finally {
      setPending(false);
    }
  };

  const confirm = async () => {
    if (!preview) return;
    setPending(true);
    try {
      const result = await runNPMImport({ session_id: session.id, selection: preview.selection }, false, inst);
      toast({ title: "Import finished", description: countsText(result.counts).replace(/^Creates/, "Created") });
      onDone({ result });
    } catch (e) {
      setPreview(null);
      if (savedButNotLoaded(e, "import")) onDone({ result: null });
      else fail(e);
    } finally {
      setPending(false);
    }
  };

  const auto = preview?.result.auto_included ?? [];

  return (
    <>
      <Steps current={preview ? 2 : 1} />
      <div className="space-y-6">
        <Card>
          <CardHeader
            title="What npme found"
            description={`${sourceLabel[session.source] ?? session.source}: ${foundText(session)}. The session ends ${formatRelative(session.expires_at)}.`}
          />
          <CardContent className="flex flex-wrap gap-2">
            <Badge tone="accent" dot>
              {s.new} new
            </Badge>
            <Badge dot>{s.exists} already in npme</Badge>
            <Badge dot>{s.merged} merged</Badge>
            <Badge tone="danger" dot>
              {s.blocked} blocked
            </Badge>
            <Badge tone="warn" dot>
              {plural(s.warnings, "item")} with warnings
            </Badge>
          </CardContent>
        </Card>

        <CheckCard check={session.check} />

        <Tabs value={tab} onValueChange={setTab} className="space-y-3">
          <TabsList aria-label="Item kinds">
            {tabs.map((t) => (
              <TabsTrigger key={t.kind} value={t.kind}>
                {t.label}
                <span className="text-xs text-muted tabular-nums">{t.list.length}</span>
              </TabsTrigger>
            ))}
          </TabsList>
          {tabs.map((t) => (
            <TabsContent key={t.kind} value={t.kind}>
              <ImportItems items={t.list} names={names} selected={selected} onSelect={select} />
            </TabsContent>
          ))}
        </Tabs>

        <ProblemAlert problem={problem} />

        <div className="sticky bottom-0 z-10 -mx-4 flex flex-wrap items-center justify-end gap-2 border-t border-line bg-canvas/95 px-4 py-3 backdrop-blur sm:mx-0 sm:rounded-xl sm:border sm:bg-surface/95">
          <p className="mr-auto text-[13px] text-muted">
            {plural(selection.length, "item")} selected. Items they need are included; you see the nginx changes first.
          </p>
          <DiscardButton />
          <Button onClick={runPreview} disabled={selection.length === 0} pending={pending && !preview}>
            Preview import
          </Button>
        </div>
      </div>

      <ChangePreviewDialog
        open={preview !== null}
        diff={preview?.result.diff ?? ""}
        pending={pending}
        title={`Import ${plural(preview?.selection.length ?? 0, "item")}`}
        confirmLabel="Import"
        onOpenChange={(o) => !o && setPreview(null)}
        onConfirm={confirm}
      >
        {preview && (
          <div className="mb-4 space-y-3 text-sm">
            <p>{countsText(preview.result.counts)}</p>
            {auto.length > 0 && (
              <div>
                <p className="font-medium">Included because selected items need them</p>
                <ul className="mt-1 list-disc space-y-0.5 pl-5 text-[13px] text-muted">
                  {auto.map((k) => (
                    <li key={k} className="break-words">
                      {names.get(k) ?? k} <span className="font-mono text-xs">({k})</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}
      </ChangePreviewDialog>
    </>
  );
}

// ---------------------------------------------------------------- Done

/** result null: the import is saved, but nginx did not load it (nginx_reload_failed). */
type Done = { result: ImportRunResult | null };

function DoneStep({ done, onRestart }: { done: Done; onRestart: () => void }) {
  const c = done.result?.counts;
  const listPath = useListPath();
  const links: { to: string; label: string; n?: number }[] = [
    { to: "/hosts", label: "Hosts", n: c?.hosts },
    { to: "/certificates", label: "Certificates", n: c?.certificates },
    { to: "/access-lists", label: "Access lists", n: c?.access_lists },
    { to: "/dns-credentials", label: "DNS credentials", n: c?.dns_credentials },
  ];
  return (
    <>
      <Steps current={3} />
      <Card>
        <CardHeader
          title={done.result ? "Import finished" : "Import saved, nginx did not load it"}
          description={
            done.result
              ? "npme created these objects:"
              : "The imported objects are saved. nginx still runs the previous configuration; the next successful change applies it."
          }
        />
        <CardContent className="space-y-4">
          <ul className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {links.map((l) => (
              <li key={l.to}>
                <Link to={listPath(l.to)} className="block rounded-lg border border-line px-4 py-3 hover:bg-raised">
                  {l.n !== undefined && <span className="block text-2xl font-semibold tabular-nums">{l.n}</span>}
                  <span className="block text-sm text-muted">{l.label}</span>
                </Link>
              </li>
            ))}
          </ul>
          <p className="text-sm">Test the hosts on npme before you switch traffic. NPM stays unchanged; switch back to roll back.</p>
          <Button variant="secondary" onClick={onRestart}>
            Import more
          </Button>
        </CardContent>
      </Card>
    </>
  );
}

// ---------------------------------------------------------------- Page

function Wizard({ data, onDone }: { data: NPMImport; onDone: (d: Done) => void }): ReactNode {
  const s = data.session;
  if (!s || s.needs_database) return <SourceStep data={data} />;
  return <ReviewStep key={s.id} session={s} onDone={onDone} />;
}

/**
 * /import: copies NPM's hosts, access lists, certificates and DNS credentials into npme. The wizard's state is the
 * server session (GET /import/npm); only the selection, the preview and the result live in the page.
 */
export function ImportPage() {
  const remote = useSelectedRemote();
  const fleet = useFleetInstances();
  const sel = useSelection();
  // Under All on a controller the import runs on the instance picked under "Runs on" (its session lives there).
  const [picked, setPicked] = useState<InstanceRef>(null);
  const target = fleet.isController && sel.value === "all" ? picked : remote;
  return (
    <InstanceProvider value={target}>
      <ImportContent key={target ?? "local"} runsOn={<RunsOnField value={picked} onChange={setPicked} />} />
    </InstanceProvider>
  );
}

function ImportContent({ runsOn }: { runsOn: ReactNode }) {
  const imp = useNPMImport();
  const [done, setDone] = useState<Done | null>(null);
  const [tab, setTab] = useState("npm");
  return (
    <>
      <PageHeader
        title="Import"
        description="Copies the configuration of Nginx Proxy Manager into npme, or the request history of an accesslog-collector into the analytics. The sources are not changed."
      />
      {/* RunsOnField renders only under All on a controller. */}
      <div className="mb-6 max-w-sm empty:hidden">{runsOn}</div>
      <Tabs value={tab} onValueChange={setTab} className="space-y-6">
        <TabsList aria-label="Import source">
          <TabsTrigger value="npm">Nginx Proxy Manager</TabsTrigger>
          <TabsTrigger value="history">Access log history</TabsTrigger>
        </TabsList>
        <TabsContent value="npm">
          {done ? (
            <DoneStep done={done} onRestart={() => setDone(null)} />
          ) : (
            <QueryState query={imp}>{(d) => <Wizard data={d} onDone={setDone} />}</QueryState>
          )}
        </TabsContent>
        <TabsContent value="history">
          <HistoryImport />
        </TabsContent>
      </Tabs>
    </>
  );
}
