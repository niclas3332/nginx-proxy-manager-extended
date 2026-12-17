import { PowerOff, TriangleAlert } from "lucide-react";
import type { ReactNode } from "react";
import { CodeBlock } from "../../components/CodeBlock";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import type { AppsSystem } from "./api";

const composeOverride = `# compose.apps.yaml
services:
  npme:
    user: "0:0"
    cap_add: [SETUID, SETGID, KILL, CHOWN]
    environment:
      NPME_APPS: "on"
    stop_grace_period: 75s`;

const composeUp = "docker compose -f compose.yaml -f compose.apps.yaml up -d";

const dockerRunFlags =
  "--user 0:0 --cap-add SETUID --cap-add SETGID --cap-add KILL --cap-add CHOWN --stop-timeout 75 -e NPME_APPS=on";

const unraidFlags = "--user 0:0 --cap-add SETUID --cap-add SETGID --cap-add KILL --cap-add CHOWN --stop-timeout=75";

function Step({ n, title, children }: { n: number; title: string; children: ReactNode }) {
  return (
    <li className="flex gap-3">
      <span className="grid size-6 shrink-0 place-items-center rounded-full bg-raised text-xs font-semibold text-muted" aria-hidden>
        {n}
      </span>
      <div className="min-w-0 flex-1 space-y-2 text-sm">
        <p className="font-medium">{title}</p>
        {children}
      </div>
    </li>
  );
}

/**
 * Shown instead of the apps pages while apps cannot run: why (turned off, or the reason of the start-up check) and
 * the exact Compose, docker run and Unraid steps that turn them on.
 */
export function AppsDisabled({ system }: { system: AppsSystem }) {
  const off = !system.enabled;
  return (
    <Card>
      <CardHeader
        title={
          <span className="flex items-center gap-2">
            {off ? <PowerOff className="size-4 text-muted" aria-hidden /> : <TriangleAlert className="size-4 text-warn" aria-hidden />}
            {off ? "Apps are turned off" : "Apps cannot run on this instance"}
          </span>
        }
        description={
          off
            ? "npme can run Node.js and PHP apps in its own container, each app as its own user in a sandbox. Apps are off by default: they need NPME_APPS=on and four extra container capabilities."
            : "NPME_APPS is on, but a start-up check failed. Fix the reason below and restart the container."
        }
      />
      <CardContent className="space-y-5">
        {!off && system.reason && (
          <p className="rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-2.5 text-[13px] break-words">{system.reason}</p>
        )}
        <p className="text-[13px] text-muted">
          The container keeps --read-only, --cap-drop ALL and no-new-privileges. It starts as root only to switch at once to the owner of /data (10001,
          on Unraid 99:100) with the capabilities SETUID, SETGID, KILL and CHOWN; nginx and the apps get none.
        </p>
        <ol className="space-y-5">
          <Step n={1} title="Docker Compose: add the apps override and start again">
            <CodeBlock text={composeOverride} copy />
            <CodeBlock text={composeUp} copy />
          </Step>
          <Step n={2} title="docker run: add these flags (and keep the others)">
            <p className="text-[13px] text-muted">--stop-timeout 75 replaces --stop-timeout 30.</p>
            <CodeBlock text={dockerRunFlags} copy />
          </Step>
          <Step n={3} title="Unraid: edit the container in advanced view">
            <p className="text-[13px] text-muted">
              In Extra Parameters replace --user 99:100 --stop-timeout=30 with the line below, then set the variable NPME_APPS to on and apply.
            </p>
            <CodeBlock text={unraidFlags} copy />
          </Step>
        </ol>
        <p className="text-[13px] text-muted">
          Compose: the master key file must be readable by npme only: chmod 400 secrets/master_key and chown 10001:10001 secrets/master_key (Unraid
          passes the key as a variable: nothing to do). A container memory limit (docker run --memory) turns on the memory guard. The README section
          Apps explains every flag.
        </p>
      </CardContent>
    </Card>
  );
}
