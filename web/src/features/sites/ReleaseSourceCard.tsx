import { RefreshCw, Trash2 } from "lucide-react";
import { useId, useMemo, useState, type ReactNode } from "react";
import { Controller, useForm, useWatch } from "react-hook-form";
import type { Problem } from "../../api/client";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Badge, type BadgeTone } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
import { Input } from "../../components/ui/input";
import { Skeleton } from "../../components/ui/skeleton";
import { Switch } from "../../components/ui/switch";
import { toast } from "../../components/ui/toast";
import { formatDateTime, formatRelative } from "../../lib/format";
import { fieldErrors, toProblem } from "../../lib/problem";
import { StaleNote, useStaleGuard } from "../../lib/useStaleGuard";
import { useCan } from "../auth/useMe";
import { useInstance } from "../fleet/instance";
import { saveReleaseSource, useCheckRelease, useDeleteReleaseSource, useReleaseSource, type ReleaseSource, type ReleaseSourceInput, type Site } from "./api";

const results: Record<string, { label: string; tone: BadgeTone }> = {
  "": { label: "Not checked yet", tone: "neutral" },
  not_modified: { label: "No new release", tone: "ok" },
  unchanged: { label: "No new release", tone: "ok" },
  deployed: { label: "Deployed", tone: "ok" },
  failed: { label: "Failed", tone: "danger" },
  rate_limited: { label: "Rate limited by GitHub", tone: "warn" },
  skipped: { label: "Skipped after 3 failures", tone: "warn" },
};

const resultOf = (r: string) => results[r] ?? { label: r, tone: "neutral" as const };

/** State of a release source in one badge: paused, or the result of the last check. */
export function ReleaseBadge({ enabled, result }: { enabled: boolean; result: string }) {
  if (!enabled) return <Badge>Polling off</Badge>;
  const r = resultOf(result);
  return (
    <Badge tone={r.tone} dot>
      {r.label}
    </Badge>
  );
}

type Values = {
  repo: string;
  assetName: string;
  interval: string;
  autoActivate: boolean;
  enabled: boolean;
  /** keep: send no token; replace: send the input; remove: send "". */
  tokenAction: "keep" | "replace" | "remove";
  token: string;
};

const toValues = (rs: ReleaseSource | null): Values => ({
  repo: rs?.repo ?? "",
  assetName: rs?.asset_name ?? "site.zip",
  interval: rs ? String(rs.interval_minutes) : "",
  autoActivate: rs?.auto_activate ?? true,
  enabled: rs?.enabled ?? true,
  tokenAction: rs?.token_set ? "keep" : "replace",
  token: "",
});

function toBody(v: Values): ReleaseSourceInput {
  const body: ReleaseSourceInput = {
    repo: v.repo.trim(),
    asset_name: v.assetName.trim() || undefined,
    enabled: v.enabled,
    auto_activate: v.autoActivate,
  };
  if (v.interval.trim() !== "") body.interval_minutes = Number(v.interval);
  if (v.tokenAction === "remove") body.token = "";
  else if (v.tokenAction === "replace" && v.token.trim() !== "") body.token = v.token.trim();
  return body;
}

/** The stored settings (not the status, which changes with every check): what the stale guard compares. */
const configKey = (rs: ReleaseSource | null) =>
  rs ? JSON.stringify([rs.repo, rs.asset_name, rs.interval_minutes, rs.auto_activate, rs.enabled, rs.token_set]) : "none";

const apiFields: Record<string, keyof Values> = {
  repo: "repo",
  asset_name: "assetName",
  interval_minutes: "interval",
  token: "token",
};

function placeErrors(p: Problem): { fields: Partial<Record<keyof Values, string>>; alert: Problem | null } {
  const fields: Partial<Record<keyof Values, string>> = {};
  let other = false;
  for (const [k, msg] of Object.entries(fieldErrors(p))) {
    if (apiFields[k]) fields[apiFields[k]] ??= msg;
    else other = true;
  }
  if (Object.keys(fields).length > 0 && !other) return { fields, alert: null };
  return { fields, alert: p };
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[8.5rem_minmax(0,1fr)] gap-3 py-2">
      <dt className="text-[13px] text-muted">{label}</dt>
      <dd className="min-w-0 text-sm break-words">{children}</dd>
    </div>
  );
}

function When({ at }: { at: string | undefined }) {
  if (!at) return <span className="text-muted">–</span>;
  return <span title={formatDateTime(at)}>{formatRelative(at)}</span>;
}

function Status({ site, rs }: { site: Site; rs: ReleaseSource }) {
  const can = useCan();
  const check = useCheckRelease();
  const s = rs.status;
  const runCheck = () =>
    check.mutate(site.id, {
      onSuccess: (r) => {
        const label = resultOf(r.result).label;
        if (r.result === "failed") toast({ tone: "danger", title: r.error || "The release could not be deployed", description: r.tag || site.name });
        else if (r.result === "deployed") toast({ title: `Release ${r.tag} deployed`, description: r.version ? `Version #${r.version.number}` : site.name });
        else toast({ title: label, description: r.tag ? `Newest release: ${r.tag}` : site.name });
      },
      onError: (e) => {
        const p = toProblem(e);
        toast({ tone: "danger", title: p.detail ?? "The check could not run", description: p.hint });
      },
    });
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-semibold">Status</h3>
        {can("sites:deploy", "site", site.id) && (
          <Button variant="secondary" size="sm" onClick={runCheck} pending={check.isPending}>
            <RefreshCw aria-hidden />
            Check now
          </Button>
        )}
      </div>
      {(check.isPending || s.running) && (
        <p className="text-[13px] text-muted" role="status">
          A check runs: npme asks GitHub and downloads and deploys a new release. A large asset can take a few minutes; the check goes on when you leave this page.
        </p>
      )}
      <dl className="divide-y divide-line rounded-lg border border-line px-3.5">
        <Row label="Last check">
          <span className="flex flex-wrap items-center gap-2">
            <When at={s.last_check_at} />
            <ReleaseBadge enabled result={s.last_result} />
            {!rs.enabled && <Badge>Polling off</Badge>}
          </span>
        </Row>
        <Row label="Deployed release">{s.deployed_tag ? <span className="font-mono text-[13px]">{s.deployed_tag}</span> : <span className="text-muted">None yet</span>}</Row>
        {rs.enabled && (
          <Row label="Next check">
            <When at={s.next_check_at} />
          </Row>
        )}
        {s.failures > 0 && (
          <Row label="Failed tries">
            {s.failures} of 3 for the newest release{s.failures >= 3 ? ": skipped until Check now" : ""}
          </Row>
        )}
        {s.last_error && (
          <Row label="Last error">
            <span className="text-danger">{s.last_error}</span>
          </Row>
        )}
        {/* The server keeps the last limit; it matters only while the last check was limited. */}
        {s.last_result === "rate_limited" && s.rate_limited_until && <Row label="Rate limited until">{formatDateTime(s.rate_limited_until)}</Row>}
      </dl>
    </div>
  );
}

function SourceForm({ site, rs }: { site: Site; rs: ReleaseSource | null }) {
  const id = useId();
  const can = useCan();
  const write = can("sites:write", "site", site.id);
  const form = useForm<Values>({ defaultValues: toValues(rs) });
  const [problem, setProblem] = useState<Problem | null>(null);
  const [pending, setPending] = useState(false);
  const guard = useStaleGuard(form, configKey(rs), () => toValues(rs), pending);
  const inst = useInstance();
  const del = useDeleteReleaseSource();
  const tokenAction = useWatch({ control: form.control, name: "tokenAction" });
  const placed = useMemo(() => (problem ? placeErrors(problem) : null), [problem]);
  const err = (k: keyof Values) => form.formState.errors[k]?.message ?? placed?.fields[k];

  const save = form.handleSubmit(async (v) => {
    setProblem(null);
    setPending(true);
    try {
      const saved = await saveReleaseSource(site.id, toBody(v), inst);
      form.reset(toValues(saved));
      toast({ title: rs ? "Release source saved" : "Release source set", description: saved.repo });
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setPending(false);
    }
  });

  return (
    <form noValidate onSubmit={save} className="space-y-5">
      {guard.stale && <StaleNote what="release source" onReload={guard.reload} />}
      <fieldset disabled={!write} className="min-w-0 space-y-5">
        <div className="grid gap-4 sm:grid-cols-2">
          <FormField label="Repository" required help="owner/name on GitHub." error={err("repo")}>
            <Input
              mono
              placeholder="octo-org/octo-site"
              autoComplete="off"
              spellCheck={false}
              {...form.register("repo", { validate: (v) => /^[^/\s]+\/[^/\s]+$/.test(v.trim()) || "Enter owner/name, for example octo-org/octo-site." })}
            />
          </FormField>
          <FormField label="Release file" help="The .zip the workflow attaches to each release. Default site.zip." error={err("assetName")}>
            <Input mono placeholder="site.zip" autoComplete="off" spellCheck={false} {...form.register("assetName")} />
          </FormField>
        </div>
        <FormField
          label="Check every (minutes)"
          help="2 to 1440 with a token, 10 to 1440 without. Empty: 5 with a token, 10 without."
          error={err("interval")}
        >
          <Input
            className="sm:max-w-48"
            type="number"
            inputMode="numeric"
            min={2}
            max={1440}
            {...form.register("interval", { validate: (v) => v.trim() === "" || (/^\d+$/.test(v) && Number(v) >= 2 && Number(v) <= 1440) || "Enter 2 to 1440, or leave it empty." })}
          />
        </FormField>
        <fieldset className="min-w-0 space-y-2">
          <legend className="mb-1.5 text-sm font-medium">GitHub token</legend>
          {rs?.token_set && (
            <div className="flex flex-wrap gap-x-5 gap-y-2 text-sm">
              {(["keep", "replace", "remove"] as const).map((a) => (
                <label key={a} className="flex items-center gap-2">
                  <input type="radio" value={a} className="accent-(--color-accent)" {...form.register("tokenAction")} />
                  {a === "keep" ? "Keep the stored token" : a === "replace" ? "Replace it" : "Remove it"}
                </label>
              ))}
            </div>
          )}
          {tokenAction === "replace" && (
            <Input
              id={`${id}-token`}
              type="password"
              autoComplete="new-password"
              aria-label="GitHub token"
              aria-invalid={err("token") ? true : undefined}
              placeholder={rs?.token_set ? "New token" : "Optional, for private repositories"}
              {...form.register("token")}
            />
          )}
          {err("token") && <p className="text-[13px] text-danger">{err("token")}</p>}
          <p className="text-[13px] text-muted">
            {rs?.token_set ? "A token is stored. npme never shows it again. " : ""}
            Needed for private repositories: a fine-grained token with read-only access to Contents. Without a token GitHub allows 60 requests per hour.
          </p>
        </fieldset>
        <div className="space-y-3">
          <Controller
            control={form.control}
            name="enabled"
            render={({ field }) => (
              <label className="flex items-center gap-3 text-sm">
                <Switch checked={field.value} onCheckedChange={field.onChange} />
                Check GitHub on the interval
              </label>
            )}
          />
          <Controller
            control={form.control}
            name="autoActivate"
            render={({ field }) => (
              <div className="flex items-center gap-2">
                <Checkbox id={`${id}-auto`} checked={field.value} onCheckedChange={(c) => field.onChange(c === true)} />
                <label htmlFor={`${id}-auto`} className="text-sm">
                  Make a new release live at once
                </label>
              </div>
            )}
          />
        </div>
      </fieldset>
      <ProblemAlert problem={placed?.alert ?? null} fields={[]} />
      {write && (
        <div className="flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
          {rs && (
            <ConfirmDialog
              trigger={
                <Button type="button" variant="ghost" className="text-danger sm:mr-auto">
                  <Trash2 aria-hidden />
                  Remove source
                </Button>
              }
              title={`Remove the release source of "${site.name}"?`}
              description="npme stops checking GitHub and forgets the token. Stored versions stay."
              confirmLabel="Remove source"
              destructive
              pending={del.isPending}
              problem={del.error ? toProblem(del.error) : null}
              onOpenChange={(o) => !o && del.reset()}
              onConfirm={async () => {
                await del.mutateAsync(site.id);
                toast({ title: "Release source removed", description: site.name });
              }}
            />
          )}
          <Button type="submit" pending={pending}>
            {rs ? "Save release source" : "Set release source"}
          </Button>
        </div>
      )}
    </form>
  );
}

/** GitHub release source of a site (variant pull): settings, status and Check now. */
export function ReleaseSourceCard({ site }: { site: Site }) {
  const rs = useReleaseSource(site.id);
  return (
    <section className="space-y-4 rounded-lg border border-line p-4">
      <div>
        <h3 className="text-sm font-semibold">Release source</h3>
        <p className="mt-0.5 text-[13px] text-muted">
          npme asks GitHub for the newest release of the repository and deploys its file when it is new. GitHub does not need to reach npme.
        </p>
      </div>
      <QueryState query={rs} loading={<Skeleton className="h-40" />}>
        {(source) => (
          <div className="space-y-6">
            {/* Remounted for another site and when the source is created or removed, so the form starts from the stored state. */}
            <SourceForm key={`${site.id}:${source ? "set" : "none"}`} site={site} rs={source} />
            {source && <Status site={site} rs={source} />}
          </div>
        )}
      </QueryState>
    </section>
  );
}
