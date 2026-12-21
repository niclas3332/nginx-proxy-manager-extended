import { Plus } from "lucide-react";
import { useState } from "react";
import { Controller } from "react-hook-form";
import { Link } from "react-router";
import { Button } from "../../../components/ui/button";
import { useCan } from "../../auth/useMe";
import { NewAppDialog } from "../../apps/NewAppDialog";
import { useListPath } from "../../fleet/instance";
import { FormField } from "../../../components/FormField";
import { Select, type SelectOption } from "../../../components/ui/select";
import type { App } from "../../apps/api";
import { runtimeLabel, stateLabel } from "../../apps/model";
import { withPreviews } from "../model";
import {
  errorOf,
  invalidBlock,
  Section,
  SwitchField,
  type HostFormApi,
} from "./fields";

function appOptions(apps: App[]): SelectOption[] {
  return [...apps]
    .sort((a, b) => a.name.localeCompare(b.name))
    .map((a) => ({
      value: a.id,
      label: a.name,
      description: `${runtimeLabel(a.runtime)} · ${a.active_version ? `${stateLabel(a.state)}, version #${a.active_version.number} live` : "nothing live yet"}`,
    }));
}

/**
 * The app a host of kind app serves, and whether WebSocket upgrades pass through. apps is undefined while the list
 * loads; appsError means the user may not list apps (the current choice is kept).
 */
export function AppSection({
  form,
  apps,
  appsError,
}: {
  form: HostFormApi;
  apps: App[] | undefined;
  appsError: boolean;
}) {
  const listPath = useListPath();
  const can = useCan();
  const [adding, setAdding] = useState(false);
  const canCreate = can("apps:write", "app", "*");
  const appId = form.watch("app.app_id");
  const error = errorOf(form, "app.app_id");
  const options = appOptions(apps ?? []);
  // Shown once the list is known (or cannot be read), so it does not flash while the list loads.
  const known = apps !== undefined || appsError;
  if (appId && known && !options.some((o) => o.value === appId))
    options.push({
      value: appId,
      label: "App not visible to you",
      description: appId,
    });
  const empty = !appsError && apps !== undefined && options.length === 0;
  const php = apps?.find((a) => a.id === appId)?.runtime.kind === "php";
  return (
    <Section
      title="App"
      description="This host sends requests to the healthy instance of the app. While the app does not run or is not healthy, nginx answers 503."
    >
      <Controller
        control={form.control}
        name="app.app_id"
        rules={{ validate: (v) => v !== "" || "Choose an app." }}
        render={({ field }) =>
          empty ? (
            <div
              {...invalidBlock(error)}
              className="rounded-lg border border-line bg-raised/50 px-3.5 py-2.5 text-[13px]"
            >
              <p className="flex flex-wrap items-center gap-2 text-muted">
                There are no apps yet.
                {canCreate && (
                  <Button size="sm" onClick={() => setAdding(true)}>
                    <Plus aria-hidden />
                    New app
                  </Button>
                )}
              </p>
              {error && <p className="mt-1 text-danger">{error}</p>}
            </div>
          ) : (
            <FormField
              label="App"
              required
              error={error}
              help={
                appsError ? (
                  "You may not list apps. The current choice is kept."
                ) : (
                  <>
                    Upload versions and change the app on the{" "}
                    <Link
                      to={listPath("/apps")}
                      className="text-accent underline-offset-2 hover:underline"
                    >
                      Apps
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
                  apps === undefined && !appsError
                    ? "Loading apps…"
                    : "Choose an app"
                }
                disabled={appsError}
                className="sm:max-w-96"
              />
            </FormField>
          )
        }
      />
      {canCreate && !empty && !appsError && (
        <div className="-mt-2">
          <Button variant="ghost" size="sm" onClick={() => setAdding(true)}>
            <Plus aria-hidden />
            New app
          </Button>
        </div>
      )}
      <NewAppDialog
        open={adding}
        onOpenChange={setAdding}
        onCreated={(x) => form.setValue("app.app_id", x.id, { shouldDirty: true, shouldValidate: true })}
      />
      <div className="space-y-4 border-t border-line pt-4">
        <SwitchField
          form={form}
          name="app.previews"
          label="Serve previews"
          help="This host sends requests to the preview instances of the app (one per branch) instead of the live one: https://<branch>.<your domain>/. Use one wildcard domain such as *.preview.example.com and a wildcard certificate."
          onChanged={(on) => {
            const n = withPreviews(form.getValues(), on);
            if (on) form.setValue("domains", n.domains, { shouldDirty: true });
            form.setValue("network.mode", n.mode, { shouldDirty: true });
            if (on) form.setValue("deploy_endpoint", false);
          }}
        />
        <SwitchField
          form={form}
          name="app.websockets"
          label="WebSockets"
          help={
            php
              ? "PHP apps run through php-fpm and do not use WebSockets; this switch has no effect for them."
              : "Passes WebSocket upgrades to the app, for example for live updates. Node.js apps only."
          }
        />
      </div>
    </Section>
  );
}
