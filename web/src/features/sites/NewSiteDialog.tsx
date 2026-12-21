import { useMemo, useState } from "react";
import { useForm } from "react-hook-form";
import { useNavigate } from "react-router";
import type { Problem } from "../../api/client";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogFooter } from "../../components/ui/dialog";
import { Input } from "../../components/ui/input";
import { toast } from "../../components/ui/toast";
import { fieldErrors, toProblem } from "../../lib/problem";
import { instancePath, useInstance } from "../fleet/instance";
import { RunsOnBody } from "../fleet/listUtil";
import { createSite, type Site } from "./api";

export type SiteValues = { name: string; keepVersions: string };

export const nameRules = {
  validate: (v: string) =>
    /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(v.trim()) || "Use 1 to 63 lower-case letters, digits and hyphens (not at the start or end).",
};

export const keepRules = {
  validate: (v: string) => (/^\d+$/.test(v) && Number(v) >= 1 && Number(v) <= 100) || "Enter a number from 1 to 100.",
};

/** Field errors of a site problem at the two inputs; the rest stays in the alert. */
export function placeSiteErrors(p: Problem): { name?: string; keepVersions?: string; alert: Problem | null } {
  if (p.code === "name_taken") return { name: [p.detail, p.hint].filter(Boolean).join(" "), alert: null };
  const out: { name?: string; keepVersions?: string } = {};
  let other = false;
  for (const [k, msg] of Object.entries(fieldErrors(p))) {
    if (k === "name") out.name ??= msg;
    else if (k === "keep_versions") out.keepVersions ??= msg;
    else other = true;
  }
  if ((out.name || out.keepVersions) && !other) return { ...out, alert: null };
  return { ...out, alert: p };
}

function NewSiteForm({ onDone, onCreated }: { onDone: () => void; onCreated?: (s: Site) => void }) {
  const navigate = useNavigate();
  const inst = useInstance();
  const form = useForm<SiteValues>({ defaultValues: { name: "", keepVersions: "10" } });
  const [problem, setProblem] = useState<Problem | null>(null);
  const placed = useMemo(() => (problem ? placeSiteErrors(problem) : null), [problem]);
  const save = form.handleSubmit(async (v) => {
    setProblem(null);
    try {
      const site = await createSite({ name: v.name.trim(), keep_versions: Number(v.keepVersions) }, inst);
      toast({ title: "Site created", description: site.name });
      onDone();
      if (onCreated) onCreated(site);
      else navigate(instancePath(inst, `/sites/${site.id}`));
    } catch (e) {
      setProblem(toProblem(e));
    }
  });
  return (
    <form
      noValidate
      onSubmit={(e) => {
        // React passes events up through portals: from a dialog inside another form the submit must stop here.
        e.stopPropagation();
        void save(e);
      }}
      className="space-y-5"
    >
      <FormField
        label="Name"
        required
        help="Lower-case letters, digits and hyphens, for example “shop”. The CLI and GitHub workflows use it."
        error={form.formState.errors.name?.message ?? placed?.name}
      >
        <Input autoFocus placeholder="shop" autoComplete="off" spellCheck={false} {...form.register("name", nameRules)} />
      </FormField>
      <FormField
        label="Versions to keep"
        help="Older versions are deleted after a deploy. The live and the previous version always stay."
        error={form.formState.errors.keepVersions?.message ?? placed?.keepVersions}
        className="sm:max-w-48"
      >
        <Input type="number" inputMode="numeric" min={1} max={100} {...form.register("keepVersions", keepRules)} />
      </FormField>
      <ProblemAlert problem={placed?.alert ?? null} fields={[]} />
      <DialogFooter>
        <DialogClose asChild>
          <Button variant="secondary">Cancel</Button>
        </DialogClose>
        <Button type="submit" pending={form.formState.isSubmitting}>
          Create site
        </Button>
      </DialogFooter>
    </form>
  );
}

/**
 * "New site": name and kept versions; opens the new site afterwards. onCreated (inline create, e.g. the host form):
 * the site is created on the surrounding instance (no "Runs on") and handed over instead of opening it.
 */
export function NewSiteDialog({ open, onOpenChange, onCreated }: { open: boolean; onOpenChange: (open: boolean) => void; onCreated?: (s: Site) => void }) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        title="New site"
        description="A site holds the versions of one static website. After creating it, upload a build and add a host of kind Static site to serve it."
      >
        {open && (
          <RunsOnBody create={!onCreated}>
            <NewSiteForm onDone={() => onOpenChange(false)} onCreated={onCreated} />
          </RunsOnBody>
        )}
      </DialogContent>
    </Dialog>
  );
}
