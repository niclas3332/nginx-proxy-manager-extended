// The host form in a dialog: create a host for a site, an app, a preview or a status page, or fix a host from the
// page where its problem shows (errors, …), without leaving that page. The dialog works on the instance of the
// surrounding InstanceProvider (the site's, app's or row's instance).
import { Pencil, Plus } from "lucide-react";
import { useState, type ReactNode } from "react";
import { ApiError } from "../../api/client";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Button, type ButtonProps } from "../../components/ui/button";
import { Dialog, DialogContent } from "../../components/ui/dialog";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { InstanceProvider, type InstanceRef } from "../fleet/instance";
import { useHost, type Host } from "./api";
import { HostDomainLinks } from "./DomainLinks";
import { HostForm } from "./HostForm";
import { kindMeta } from "./kinds";
import { isKind, type Kind } from "./model";

/**
 * "New <kind> host" in place. siteId / appId preselect the site or app, previews starts a preview host; onCreated
 * gets the saved host (e.g. the status page form selects it).
 */
export function NewHostDialog({
  open,
  onOpenChange,
  kind,
  siteId,
  appId,
  previews,
  onCreated,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  kind: Kind;
  siteId?: string;
  appId?: string;
  previews?: boolean;
  onCreated?: (h: Host) => void;
}) {
  const meta = kindMeta[kind];
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent title={previews ? "New preview host" : `New ${meta.label.toLowerCase()} host`} description={meta.description} wide>
        {open && (
          <HostForm
            kind={kind}
            siteId={siteId}
            appId={appId}
            previews={previews}
            onCancel={() => onOpenChange(false)}
            onDone={(h) => {
              onCreated?.(h);
              onOpenChange(false);
            }}
          />
        )}
      </DialogContent>
    </Dialog>
  );
}

/** A button that opens NewHostDialog. */
export function NewHostButton({
  children,
  variant,
  size,
  ...props
}: Omit<Parameters<typeof NewHostDialog>[0], "open" | "onOpenChange"> & { children: ReactNode; variant?: ButtonProps["variant"]; size?: ButtonProps["size"] }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button variant={variant} size={size} onClick={() => setOpen(true)}>
        <Plus aria-hidden />
        {children}
      </Button>
      <NewHostDialog open={open} onOpenChange={setOpen} {...props} />
    </>
  );
}

function EditBody({ id, onClose }: { id: string; onClose: () => void }) {
  const host = useHost(id);
  const can = useCan();
  if (host.error instanceof ApiError && host.error.status === 404) {
    return <ProblemAlert problem={{ ...toProblem(host.error), detail: "This host does not exist any more." }} />;
  }
  return (
    <QueryState query={host}>
      {(h) => {
        const kind = isKind(h.kind) ? h.kind : "proxy";
        if (kind === "admin" && !can("settings:write", "host", "*")) {
          return <p className="text-sm text-muted">Changing the admin host needs the settings:write permission.</p>;
        }
        return (
          <>
            <HostDomainLinks host={h} className="mb-4" />
            <HostForm key={h.id} host={h} kind={kind} onCancel={onClose} onDone={onClose} />
          </>
        );
      }}
    </QueryState>
  );
}

/** Edit a host of instance in place (null = this instance). */
export function EditHostDialog({
  open,
  onOpenChange,
  instance,
  hostId,
  name,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  instance: InstanceRef;
  hostId: string;
  /** Shown in the title while the host loads. */
  name?: string;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent title={name ? `Edit host "${name}"` : "Edit host"} description="Save shows the nginx changes first." wide>
        {open && (
          <InstanceProvider value={instance}>
            <EditBody id={hostId} onClose={() => onOpenChange(false)} />
          </InstanceProvider>
        )}
      </DialogContent>
    </Dialog>
  );
}

/**
 * "Edit host" of a row (errors, incidents, …): opens the host form of that host on its instance in place. Nothing
 * without a host ID ("_" = requests without a host) or without hosts:read.
 */
export function EditHostButton({
  instance,
  hostId,
  name,
  label = "Edit host",
  compact = false,
}: {
  instance: InstanceRef;
  hostId: string;
  name?: string;
  label?: string;
  /** Icon only (table cells). */
  compact?: boolean;
}) {
  const can = useCan();
  const [open, setOpen] = useState(false);
  if (!hostId || hostId === "_" || !can("hosts:read", "host", hostId)) return null;
  return (
    <>
      <Button
        variant="ghost"
        size={compact ? "icon" : "sm"}
        className={compact ? "size-7 shrink-0 text-muted hover:text-ink" : undefined}
        onClick={() => setOpen(true)}
        aria-label={name ? `${label} ${name}` : label}
        title={compact ? label : undefined}
      >
        <Pencil aria-hidden />
        {!compact && label}
      </Button>
      <EditHostDialog open={open} onOpenChange={setOpen} instance={instance} hostId={hostId} name={name} />
    </>
  );
}

/**
 * The hosts that still use an object (delete dialogs of access lists, certificates, networks, apps): each with "Edit"
 * that opens the host form in place, so the object can be taken off the host without leaving the dialog.
 */
export function UsedByHosts({ instance, hosts, text }: { instance: InstanceRef; hosts: { id: string; name: string }[]; text: ReactNode }) {
  if (hosts.length === 0) return null;
  return (
    <div className="mb-3 rounded-lg border border-line bg-raised/50 px-3.5 py-2.5 text-[13px]">
      <p className="mb-1.5">{text}</p>
      <ul className="space-y-1">
        {hosts.map((h) => (
          <li key={h.id} className="flex items-center justify-between gap-2">
            <span className="min-w-0 truncate font-medium">{h.name}</span>
            <EditHostButton instance={instance} hostId={h.id} name={h.name} label="Edit" />
          </li>
        ))}
      </ul>
    </div>
  );
}
