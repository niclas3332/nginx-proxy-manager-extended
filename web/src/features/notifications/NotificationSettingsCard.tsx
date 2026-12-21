import { QueryState } from "../../components/QueryState";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { useCan } from "../auth/useMe";
import { FfNumber, FfSwitch, FfText, FieldNote, FleetSaveBar, FleetScope, FleetStale, useFleetForm } from "../fleet/FleetForm";
import { qk } from "../../api/keys";
import { saveNotifySettings, type NotifySettings } from "./api";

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

const days = (max: number) => (v: number) => (Number.isInteger(v) && v >= 1 && v <= max ? undefined : `Enter a number between 1 and ${max} days.`);

/** The settings form (of every instance under All). */
function NotificationSettingsBody() {
  const can = useCan();
  const readOnly = !can("notifications:write");
  const form = useFleetForm<NotifySettings, Values>({
    op: "get-notification-settings",
    queryKey: qk.notifySettings,
    what: "Notification settings",
    toValues,
    write: (ref, v) => saveNotifySettings({ ...v, web_push_contact: v.web_push_contact.trim() }, ref),
    validate: { history_days: days(365), cert_expiry_days: days(60) },
  });
  const forced = form.rows.filter((r) => r.body.update_check_forced_off);
  const allForced = form.rows.length > 0 && forced.length === form.rows.length;
  const update = form.field("update_check");
  return (
    <QueryState query={form.query} isEmpty={() => false}>
      {() => (
        <form noValidate onSubmit={(e) => e.preventDefault()} className="space-y-5">
          <FleetScope form={form} />
          <FleetStale form={form} what="configuration" />
          <fieldset disabled={readOnly} className="min-w-0 space-y-5">
            <div>
              <div className="flex items-start justify-between gap-4">
                <div className="min-w-0">
                  <label htmlFor="update-check" className="text-sm font-medium">
                    Check for updates
                  </label>
                  <p className="mt-0.5 text-[13px] text-muted">
                    {allForced
                      ? "Turned off by NPME_UPDATE_CHECK=off"
                      : "Once a day npme asks GitHub for the latest release and tells you when a newer one exists. Nothing else is sent."}
                    {!allForced && forced.length > 0 && ` Turned off by NPME_UPDATE_CHECK=off on ${forced.map((r) => r.name).join(", ")}.`}
                  </p>
                </div>
                {allForced ? (
                  <FfSwitch field={{ ...update, value: false, mixed: false }} label="Check for updates" id="update-check" disabled className="mt-0.5" />
                ) : (
                  <FfSwitch field={update} label="Check for updates" id="update-check" className="mt-0.5" />
                )}
              </div>
              {!allForced && <FieldNote field={update} />}
            </div>
            <div className="grid gap-5 sm:grid-cols-2">
              <FfNumber field={form.field("history_days")} label="Keep history for" required min={1} max={365} unit="days" help="Days (1 to 365). Older events are deleted." />
              <FfNumber
                field={form.field("cert_expiry_days")}
                label="Warn before certificates expire"
                required
                min={1}
                max={60}
                unit="days"
                help="Days (1 to 60). Above 30 days, ACME certificates that renew normally also appear."
              />
            </div>
            <FfText
              field={form.field("web_push_contact")}
              label="Browser push contact e-mail"
              type="email"
              placeholder="admin@example.com"
              format={(v) => v || "the project address"}
              help="Sent to push services so they can reach you if your server misbehaves. Empty: the project address is used."
            />
          </fieldset>
          <FleetSaveBar
            form={form}
            label="Save notification settings"
            readOnly={readOnly}
            readOnlyText="You can see these settings, but changing them needs the notifications:write permission."
            fields={["history_days", "cert_expiry_days", "web_push_contact"]}
          />
        </form>
      )}
    </QueryState>
  );
}

/** Global notification settings on the Settings page: update check, history, certificate warning time, push contact. */
export function NotificationSettingsCard() {
  return (
    <Card>
      <CardHeader
        title="Notifications"
        description="Channels and rules are on the Notifications page. These settings apply to all of them. Saved changes are recorded in the audit log."
      />
      <CardContent>
        <NotificationSettingsBody />
      </CardContent>
    </Card>
  );
}
