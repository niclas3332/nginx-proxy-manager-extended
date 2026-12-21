import { Trash2 } from "lucide-react";
import { useMemo, useState } from "react";
import { useForm } from "react-hook-form";
import { useNavigate } from "react-router";
import type { Problem } from "../../api/client";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { toast } from "../../components/ui/toast";
import { formatBytes } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { StaleNote, useStaleGuard } from "../../lib/useStaleGuard";
import { useCan } from "../auth/useMe";
import { useInstance, useListPath } from "../fleet/instance";
import { updateSite, useDeleteSite, type Site } from "./api";
import { keepRules, nameRules, placeSiteErrors, type SiteValues } from "./NewSiteDialog";

const toValues = (s: Site): SiteValues => ({ name: s.name, keepVersions: String(s.keep_versions) });

/** Settings tab: name and kept versions; danger zone with delete. */
export function SiteSettingsTab({ site }: { site: Site }) {
  const can = useCan();
  const navigate = useNavigate();
  const inst = useInstance();
  const listPath = useListPath();
  const write = can("sites:write", "site", site.id);
  const form = useForm<SiteValues>({ defaultValues: toValues(site) });
  const [problem, setProblem] = useState<Problem | null>(null);
  const [pending, setPending] = useState(false);
  // Compared on the settings only: updated_at also changes with every deploy.
  const guard = useStaleGuard(form, `${site.name}|${site.keep_versions}`, () => toValues(site), pending);
  const placed = useMemo(() => (problem ? placeSiteErrors(problem) : null), [problem]);
  const del = useDeleteSite();

  const save = form.handleSubmit(async (v) => {
    setProblem(null);
    setPending(true);
    try {
      const saved = await updateSite(site.id, { name: v.name.trim(), keep_versions: Number(v.keepVersions) }, inst);
      form.reset(toValues(saved));
      toast({ title: "Site saved", description: saved.name });
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setPending(false);
    }
  });

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader title="Settings" />
        <CardContent>
          <form noValidate onSubmit={save} className="space-y-5">
            {guard.stale && <StaleNote what="site" onReload={guard.reload} />}
            <fieldset disabled={!write} className="min-w-0 space-y-5">
              <FormField
                label="Name"
                required
                help="Workflows and npme deploy commands that use the old name stop working after a rename."
                error={form.formState.errors.name?.message ?? placed?.name}
                className="sm:max-w-sm"
              >
                <Input autoComplete="off" spellCheck={false} {...form.register("name", nameRules)} />
              </FormField>
              <FormField
                label="Versions to keep"
                help="1 to 100. A smaller number applies with the next deploy. The live and the previous version always stay."
                error={form.formState.errors.keepVersions?.message ?? placed?.keepVersions}
                className="sm:max-w-48"
              >
                <Input type="number" inputMode="numeric" min={1} max={100} {...form.register("keepVersions", keepRules)} />
              </FormField>
            </fieldset>
            <ProblemAlert problem={placed?.alert ?? null} fields={[]} />
            {write && (
              <div className="flex justify-end">
                <Button type="submit" pending={pending}>
                  Save settings
                </Button>
              </div>
            )}
          </form>
        </CardContent>
      </Card>
      {can("sites:delete", "site", site.id) && (
        <Card className="border-danger/40">
          <CardHeader title="Danger zone" />
          <CardContent className="flex flex-wrap items-center justify-between gap-3">
            <p className="max-w-prose text-sm text-muted">
              Deletes the site with its {site.versions_count} {site.versions_count === 1 ? "version" : "versions"} ({formatBytes(site.storage_bytes)}) and its
              release source. A host that serves the site must be deleted or changed first.
            </p>
            <ConfirmDialog
              trigger={
                <Button variant="destructive">
                  <Trash2 aria-hidden />
                  Delete site
                </Button>
              }
              title={`Delete site "${site.name}"?`}
              description="All versions and their files are deleted. This cannot be undone."
              confirmLabel="Delete site"
              destructive
              pending={del.isPending}
              problem={del.error ? toProblem(del.error) : null}
              onOpenChange={(o) => !o && del.reset()}
              onConfirm={async () => {
                await del.mutateAsync(site.id);
                toast({ title: "Site deleted", description: site.name });
                // replace: Back must not open the deleted site.
                navigate(listPath("/sites"), { replace: true });
              }}
            />
          </CardContent>
        </Card>
      )}
    </div>
  );
}
