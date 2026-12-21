import { Plus } from "lucide-react";
import { useState } from "react";
import { Controller } from "react-hook-form";
import { Link } from "react-router";
import { Button } from "../../../components/ui/button";
import { useCan } from "../../auth/useMe";
import { NewSiteDialog } from "../../sites/NewSiteDialog";
import { useListPath } from "../../fleet/instance";
import { FormField } from "../../../components/FormField";
import { Select, type SelectOption } from "../../../components/ui/select";
import type { Site } from "../../sites/api";
import { withPreviews } from "../model";
import {
  errorOf,
  invalidBlock,
  Section,
  SwitchField,
  type HostFormApi,
} from "./fields";

function siteOptions(sites: Site[]): SelectOption[] {
  return [...sites]
    .sort((a, b) => a.name.localeCompare(b.name))
    .map((s) => ({
      value: s.id,
      label: s.name,
      description: s.active_version
        ? `Version #${s.active_version.number} live`
        : "Nothing live yet",
    }));
}

/**
 * The static site a host of kind site serves, and how it is served. sites is undefined while the list loads;
 * sitesError means the user may not list sites (the current choice is kept).
 */
export function SiteSection({
  form,
  sites,
  sitesError,
}: {
  form: HostFormApi;
  sites: Site[] | undefined;
  sitesError: boolean;
}) {
  const listPath = useListPath();
  const can = useCan();
  const [adding, setAdding] = useState(false);
  const canCreate = can("sites:write", "site", "*");
  const siteId = form.watch("site.site_id");
  const error = errorOf(form, "site.site_id");
  const options = siteOptions(sites ?? []);
  // Shown once the list is known (or cannot be read), so it does not flash while the list loads.
  const known = sites !== undefined || sitesError;
  if (siteId && known && !options.some((o) => o.value === siteId))
    options.push({
      value: siteId,
      label: "Site not visible to you",
      description: siteId,
    });
  const empty = !sitesError && sites !== undefined && options.length === 0;
  return (
    <Section
      title="Static site"
      description="This host serves the live version of the site. When another version goes live, the host serves it at once."
    >
      <Controller
        control={form.control}
        name="site.site_id"
        rules={{ validate: (v) => v !== "" || "Choose a site." }}
        render={({ field }) =>
          empty ? (
            <div
              {...invalidBlock(error)}
              className="rounded-lg border border-line bg-raised/50 px-3.5 py-2.5 text-[13px]"
            >
              <p className="flex flex-wrap items-center gap-2 text-muted">
                There are no sites yet.
                {canCreate && (
                  <Button size="sm" onClick={() => setAdding(true)}>
                    <Plus aria-hidden />
                    New site
                  </Button>
                )}
              </p>
              {error && <p className="mt-1 text-danger">{error}</p>}
            </div>
          ) : (
            <FormField
              label="Site"
              required
              error={error}
              help={
                sitesError ? (
                  "You may not list sites. The current choice is kept."
                ) : (
                  <>
                    Upload versions and set up deploys on the{" "}
                    <Link
                      to={listPath("/sites")}
                      className="text-accent underline-offset-2 hover:underline"
                    >
                      Sites
                    </Link>{" "}
                    page.
                  </>
                )
              }
            >
              <Select
                value={field.value || undefined}
                onValueChange={field.onChange}
                options={options}
                placeholder={
                  sites === undefined && !sitesError
                    ? "Loading sites…"
                    : "Choose a site"
                }
                disabled={sitesError}
                className="sm:max-w-96"
              />
            </FormField>
          )
        }
      />
      {canCreate && !empty && !sitesError && (
        <div className="-mt-2">
          <Button variant="ghost" size="sm" onClick={() => setAdding(true)}>
            <Plus aria-hidden />
            New site
          </Button>
        </div>
      )}
      <NewSiteDialog
        open={adding}
        onOpenChange={setAdding}
        onCreated={(x) => form.setValue("site.site_id", x.id, { shouldDirty: true, shouldValidate: true })}
      />
      <div className="space-y-4 border-t border-line pt-4">
        <SwitchField
          form={form}
          name="site.previews"
          label="Serve previews"
          help="This host shows the preview versions of the site (one per branch) instead of the live one: https://<branch>.<your domain>/. Use one wildcard domain such as *.preview.example.com and a wildcard certificate."
          onChanged={(on) => {
            const n = withPreviews(form.getValues(), on);
            if (on) form.setValue("domains", n.domains, { shouldDirty: true });
            form.setValue("network.mode", n.mode, { shouldDirty: true });
            if (on) form.setValue("deploy_endpoint", false);
          }}
        />
        <SwitchField
          form={form}
          name="site.spa"
          label="Single-page app"
          help="Unknown paths show index.html, so the app's own router handles them."
        />
        <SwitchField
          form={form}
          name="site.cache_assets"
          label="Cache hashed assets for a year"
          help="Browsers keep files with a hash in the name (for example /assets/index-BXk2a9Zq.js) for a year. Everything else is checked again on each visit."
        />
      </div>
    </Section>
  );
}
