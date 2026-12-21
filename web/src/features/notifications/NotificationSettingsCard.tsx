import { useState } from "react";
import { Controller, useForm } from "react-hook-form";
import type { Problem } from "../../api/client";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { Switch } from "../../components/ui/switch";
import { toast } from "../../components/ui/toast";
import { fieldErrors, toProblem } from "../../lib/problem";
import { StaleNote, useStaleGuard } from "../../lib/useStaleGuard";
import { useCan } from "../auth/useMe";
import { useInstance, type InstanceRef } from "../fleet/instance";
import { FleetSettingsCompare, type CompareField } from "../fleet/FleetSettingsCompare";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { useFleetInstances, useLiveFleet, useSelection } from "../fleet/lists";
import { qk } from "../../api/keys";
import {
  saveNotifySettings,
  useNotifySettings,
  type NotifySettings,
} from "./api";

type Values = {
  update_check: boolean;
  history_days: number;
  cert_expiry_days: number;
  web_push_contact: string;
};

const toValues = (s: NotifySettings): Values => ({
  update_check: s.update_check,
  history_days: s.history_days,
  cert_expiry_days: s.cert_expiry_days,
  web_push_contact: s.web_push_contact,
});

const dayRules = (what: string, max: number) => ({
  valueAsNumber: true as const,
  validate: (v: number) =>
    (Number.isInteger(v) && v >= 1 && v <= max) ||
    `Enter ${what} between 1 and ${max} days.`,
});

function SettingsForm({
  saved,
  readOnly,
}: {
  saved: NotifySettings;
  readOnly: boolean;
}) {
  const form = useForm<Values>({ defaultValues: toValues(saved) });
  // The settings have no updated_at; their values are the version.
  const inst = useInstance();
  const guard = useStaleGuard(form, JSON.stringify(toValues(saved)), () =>
    toValues(saved),
  );
  const [problem, setProblem] = useState<Problem | null>(null);
  const [pending, setPending] = useState(false);
  const serverErrors = problem ? fieldErrors(problem) : {};
  const errorOf = (name: keyof Values) =>
    form.formState.errors[name]?.message ?? serverErrors[name];

  const submit = form.handleSubmit(async (v) => {
    setProblem(null);
    setPending(true);
    try {
      await saveNotifySettings(
        {
          ...v,
          web_push_contact: v.web_push_contact.trim(),
        },
        inst,
      );
      form.reset({ ...v, web_push_contact: v.web_push_contact.trim() });
      toast({ title: "Notification settings saved" });
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setPending(false);
    }
  });

  return (
    <form noValidate onSubmit={submit} className="space-y-5">
      {guard.stale && (
        <StaleNote what="configuration" onReload={guard.reload} />
      )}
      <fieldset disabled={readOnly} className="min-w-0 space-y-5">
        <div className="flex items-start justify-between gap-4">
          <div className="min-w-0">
            <label htmlFor="update-check" className="text-sm font-medium">
              Check for updates
            </label>
            <p className="mt-0.5 text-[13px] text-muted">
              {saved.update_check_forced_off
                ? "Turned off by NPME_UPDATE_CHECK=off"
                : "Once a day npme asks GitHub for the latest release and tells you when a newer one exists. Nothing else is sent."}
            </p>
          </div>
          <Controller
            control={form.control}
            name="update_check"
            render={({ field }) => (
              <Switch
                id="update-check"
                checked={field.value && !saved.update_check_forced_off}
                disabled={saved.update_check_forced_off || readOnly}
                onCheckedChange={field.onChange}
                className="mt-0.5"
              />
            )}
          />
        </div>
        <div className="grid gap-5 sm:grid-cols-2">
          <FormField
            label="Keep history for"
            required
            error={errorOf("history_days")}
            help="Days (1 to 365). Older events are deleted."
          >
            <Input
              type="number"
              inputMode="numeric"
              min={1}
              max={365}
              className="sm:max-w-40"
              {...form.register("history_days", dayRules("a number", 365))}
            />
          </FormField>
          <FormField
            label="Warn before certificates expire"
            required
            error={errorOf("cert_expiry_days")}
            help="Days (1 to 60). Above 30 days, ACME certificates that renew normally also appear."
          >
            <Input
              type="number"
              inputMode="numeric"
              min={1}
              max={60}
              className="sm:max-w-40"
              {...form.register("cert_expiry_days", dayRules("a number", 60))}
            />
          </FormField>
        </div>
        <FormField
          label="Browser push contact e-mail"
          error={errorOf("web_push_contact")}
          help="Sent to push services so they can reach you if your server misbehaves. Empty: the project address is used."
        >
          <Input
            type="email"
            autoComplete="off"
            placeholder="admin@example.com"
            {...form.register("web_push_contact")}
          />
        </FormField>
      </fieldset>
      <ProblemAlert
        problem={problem}
        fields={["history_days", "cert_expiry_days", "web_push_contact"]}
      />
      {readOnly ? (
        <p className="text-[13px] text-muted">
          You can see these settings, but changing them needs the
          notifications:write permission.
        </p>
      ) : (
        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="submit"
            pending={pending}
            disabled={!form.formState.isDirty}
          >
            Save notification settings
          </Button>
          {form.formState.isDirty && (
            <Button
              variant="ghost"
              onClick={() => {
                form.reset();
                setProblem(null);
              }}
              disabled={pending}
            >
              Discard changes
            </Button>
          )}
        </div>
      )}
    </form>
  );
}

const fields: CompareField<NotifySettings>[] = [
  {
    key: "update_check",
    label: "Check for updates",
    show: (s) => (s.update_check_forced_off ? "Off (NPME_UPDATE_CHECK=off)" : s.update_check ? "On" : "Off"),
  },
  { key: "history_days", label: "Keep history for", show: (s) => `${s.history_days} days` },
  { key: "cert_expiry_days", label: "Warn before certificates expire", show: (s) => `${s.cert_expiry_days} days` },
  { key: "web_push_contact", label: "Browser push contact e-mail", show: (s) => s.web_push_contact || "(project address)" },
];

const pickSettings = (b: unknown) => [b as NotifySettings];

function applySettings(source: NotifySettings, target: { _instance: InstanceRef }) {
  return saveNotifySettings(
    {
      update_check: source.update_check,
      history_days: source.history_days,
      cert_expiry_days: source.cert_expiry_days,
      web_push_contact: source.web_push_contact,
    },
    target._instance,
  );
}

/** Under All on a controller: the notification settings of every instance, Edit and Apply to all instances. */
function FleetNotificationSettings({ canWrite }: { canWrite: boolean }) {
  const sel = useSelection();
  const live = useLiveFleet<NotifySettings>("get-notification-settings", {}, pickSettings, {
    key: [...qk.notifySettings, "live"],
  });
  return (
    <div className="space-y-4">
      <InstanceBanners instances={live.instances} what="notification settings" />
      <QueryState query={live.query}>
        {(rows) => (
          <FleetSettingsCompare
            rows={rows}
            instances={live.instances}
            fields={fields}
            what="notification settings"
            canWrite={canWrite}
            onEdit={(i) => sel.set(i ?? "local")}
            apply={applySettings}
          />
        )}
      </QueryState>
    </div>
  );
}

/** Global notification settings on the Settings page: update check, history, certificate warning time, push contact. */
export function NotificationSettingsCard() {
  const can = useCan();
  const fleet = useFleetInstances();
  const sel = useSelection();
  const all = fleet.isController && sel.value === "all";
  const settings = useNotifySettings();
  if (all) {
    return (
      <Card>
        <CardHeader
          title="Notifications"
          description="Channels and rules are on the Notifications page. These settings of every instance apply to all of its channels."
        />
        <CardContent>
          <FleetNotificationSettings canWrite={can("notifications:write")} />
        </CardContent>
      </Card>
    );
  }
  return (
    <Card>
      <CardHeader
        title="Notifications"
        description="Channels and rules are on the Notifications page. These settings apply to all of them. Saved changes are recorded in the audit log."
      />
      <CardContent>
        <QueryState query={settings}>
          {(s) => (
            <SettingsForm saved={s} readOnly={!can("notifications:write")} />
          )}
        </QueryState>
      </CardContent>
    </Card>
  );
}
