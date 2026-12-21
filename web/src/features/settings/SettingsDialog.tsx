// Settings of one instance in a dialog, opened from the page that needs them ("CrowdSec is off", "Scanning is turned
// off", "Default checks are off", …): the card's own form, so the user never leaves the page to change a setting.
import { Settings } from "lucide-react";
import { useState, type ComponentType, type ReactNode } from "react";
import { Button, type ButtonProps } from "../../components/ui/button";
import { Dialog, DialogContent } from "../../components/ui/dialog";
import { ErrorSettingsBody } from "../errors/ErrorSettingsCard";
import { OneInstanceSettings } from "../fleet/FleetSettings";
import type { InstanceRef } from "../fleet/instance";
import { useFleetInstances } from "../fleet/lists";
import { SecuritySettingsBody } from "../security/SecuritySettingsCard";
import { UptimeSettingsBody } from "../uptime/UptimeSettingsCard";
import { CrowdSecBody } from "./CrowdSecCard";

export type SettingsKind = "crowdsec" | "errors" | "security" | "uptime";

const specs: Record<SettingsKind, { title: string; description: string; Body: ComponentType }> = {
  crowdsec: {
    title: "CrowdSec settings",
    description: "Local API, bouncer key, machine login, AppSec and captcha. Saved changes are recorded in the audit log.",
    Body: CrowdSecBody,
  },
  errors: {
    title: "Error reporting settings",
    description: "Spike incidents and broken endpoint detection. Saved changes are recorded in the audit log.",
    Body: ErrorSettingsBody,
  },
  security: {
    title: "Security scanning settings",
    description: "Whether to scan, when to notify and which packages to skip. Saved changes are recorded in the audit log.",
    Body: SecuritySettingsBody,
  },
  uptime: {
    title: "Uptime settings",
    description: "Default checks of new hosts and how long results are kept. Saved changes are recorded in the audit log.",
    Body: UptimeSettingsBody,
  },
};

/** The settings form of kind for exactly one instance (null = this one), in a dialog. */
export function SettingsDialog({
  kind,
  instance,
  open,
  onOpenChange,
}: {
  kind: SettingsKind;
  instance: InstanceRef;
  open: boolean;
  onOpenChange: (o: boolean) => void;
}) {
  const fleet = useFleetInstances();
  const spec = specs[kind];
  const on = fleet.isController ? ` of ${fleet.nameOf(instance)}` : "";
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent title={`${spec.title}${on}`} description={spec.description} wide>
        {/* React passes events up through portals: a save here must not submit a form around the dialog. */}
        <div onSubmit={(e) => e.stopPropagation()}>
          {open && (
            <OneInstanceSettings instance={instance}>
              <spec.Body />
            </OneInstanceSettings>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}

/** A button that opens the settings of kind of one instance in place. */
export function SettingsButton({
  kind,
  instance,
  children,
  variant = "secondary",
  size = "sm",
  className,
}: {
  kind: SettingsKind;
  instance: InstanceRef;
  children: ReactNode;
  variant?: ButtonProps["variant"];
  size?: ButtonProps["size"];
  className?: string;
}) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button variant={variant} size={size} className={className} onClick={() => setOpen(true)}>
        <Settings aria-hidden />
        {children}
      </Button>
      <SettingsDialog kind={kind} instance={instance} open={open} onOpenChange={setOpen} />
    </>
  );
}
