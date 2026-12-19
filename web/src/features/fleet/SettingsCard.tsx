import { useState } from "react";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { toast } from "../../components/ui/toast";
import { toProblem } from "../../lib/problem";
import { useUpdateFleetSettings, type FleetSettings } from "./api";

function Form({ saved, delayHelp }: { saved: FleetSettings; delayHelp: string }) {
  const save = useUpdateFleetSettings();
  const [name, setName] = useState(saved.name);
  const [delay, setDelay] = useState(String(saved.offline_delay_minutes));
  const minutes = Number(delay);
  const valid = Number.isInteger(minutes) && minutes >= 1 && minutes <= 60;
  const dirty = name !== saved.name || minutes !== saved.offline_delay_minutes;
  return (
    <form
      noValidate
      className="space-y-4"
      onSubmit={(e) => {
        e.preventDefault();
        save.mutate(
          { name, offline_delay_minutes: minutes },
          { onSuccess: () => toast({ title: "Fleet settings saved" }) },
        );
      }}
    >
      <FormField label="Name of this instance" help="Shown to the other instances of the fleet. Empty = npme.">
        <Input value={name} maxLength={100} className="sm:max-w-80" onChange={(e) => setName(e.target.value)} />
      </FormField>
      <FormField label="Offline alert delay" help={delayHelp} error={valid ? undefined : "Enter a number between 1 and 60 minutes."}>
        <Input type="number" inputMode="numeric" min={1} max={60} className="sm:max-w-40" value={delay} onChange={(e) => setDelay(e.target.value)} />
      </FormField>
      <ProblemAlert problem={save.error ? toProblem(save.error) : null} />
      <Button type="submit" pending={save.isPending} disabled={!dirty || !valid}>
        Save fleet settings
      </Button>
    </form>
  );
}

/** Name of this instance and the minutes before an offline alert. Remounts when the stored values change. */
export function SettingsCard({ settings, delayHelp }: { settings: FleetSettings; delayHelp: string }) {
  return (
    <Card>
      <CardHeader title="Settings" description="Saved changes are recorded in the audit log." />
      <CardContent>
        <Form key={`${settings.name}|${settings.offline_delay_minutes}`} saved={settings} delayHelp={delayHelp} />
      </CardContent>
    </Card>
  );
}
