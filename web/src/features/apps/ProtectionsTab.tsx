import { Info, ShieldCheck, ShieldOff, TriangleAlert } from "lucide-react";
import type { ReactNode } from "react";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { SkeletonRows } from "../../components/ui/skeleton";
import { cn } from "../../lib/cn";
import { formatNumber } from "../../lib/format";
import { useAppsSystem, type AppsSystem } from "./api";

type Protection = NonNullable<AppsSystem["protections"]>[number];

/**
 * Hard links (Ruling T9-4): Landlock filesystem rules or fs.protected_hardlinks=1 stop an app from hard-linking
 * npme's files into its folder; without both, apps cannot run.
 */
function HardLinks({ list }: { list: Protection[] }) {
  const fs = list.find((p) => p.id === "landlock_fs")?.active ?? false;
  const sysctl = list.find((p) => p.id === "protected_hardlinks")?.active ?? false;
  const ok = fs || sysctl;
  return (
    <p className={cn("flex gap-2 rounded-lg border px-3.5 py-2.5 text-[13px]", ok ? "border-line bg-raised/50" : "border-danger/30 bg-danger-soft")}>
      {ok ? <ShieldCheck className="mt-0.5 size-4 shrink-0 text-ok" aria-hidden /> : <TriangleAlert className="mt-0.5 size-4 shrink-0 text-danger" aria-hidden />}
      <span className="min-w-0">
        <span className="font-medium">Hard links: </span>
        {fs && sysctl
          ? "blocked twice, by the Landlock filesystem rules and by fs.protected_hardlinks=1. An app cannot link npme's files into its folder."
          : fs
            ? "blocked by the Landlock filesystem rules. An app cannot link npme's files into its folder."
            : sysctl
              ? "blocked by fs.protected_hardlinks=1 (Landlock filesystem rules are not active). An app cannot link files it does not own."
              : "not blocked: without Landlock filesystem rules and with fs.protected_hardlinks=0 an app could link npme's files into its folder, so apps cannot run. Set the host sysctl fs.protected_hardlinks=1."}
      </span>
    </p>
  );
}

function ProtectionRow({ p }: { p: Protection }) {
  return (
    <li className="flex gap-3 py-3">
      {p.active ? <ShieldCheck className="mt-0.5 size-4 shrink-0 text-ok" aria-hidden /> : <ShieldOff className="mt-0.5 size-4 shrink-0 text-muted" aria-hidden />}
      <div className="min-w-0 flex-1">
        <p className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <span className="text-sm font-medium">{p.name}</span>
          {p.active ? (
            <Badge tone="ok" dot>
              Active
            </Badge>
          ) : (
            <Badge tone="neutral" dot>
              Not active
            </Badge>
          )}
        </p>
        <p className="mt-0.5 text-[13px] break-words text-muted">{p.detail}</p>
      </div>
    </li>
  );
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid gap-0.5 py-2 sm:grid-cols-[14rem_1fr] sm:gap-4">
      <dt className="text-[13px] text-muted">{label}</dt>
      <dd className="min-w-0 text-sm">{children}</dd>
    </div>
  );
}

function Protections({ s }: { s: AppsSystem }) {
  const list = s.protections ?? [];
  const active = list.filter((p) => p.active).length;
  return (
    <div className="space-y-6">
      <Card>
        <CardHeader
          title="Sandbox protections"
          description={
            s.enabled
              ? `What this kernel and container offer, checked once when npme started: ${formatNumber(active)} of ${formatNumber(list.length)} active.`
              : "npme checks what the kernel offers when apps are turned on."
          }
        />
        <CardContent className="space-y-4">
          {s.enabled ? (
            <>
              <ul className="divide-y divide-line">
                {list.map((p) => (
                  <ProtectionRow key={p.id} p={p} />
                ))}
              </ul>
              <HardLinks list={list} />
            </>
          ) : (
            <p className="flex gap-2 text-sm text-muted">
              <Info className="mt-0.5 size-4 shrink-0" aria-hidden />
              Apps are turned off, so npme has not checked the kernel. After turning them on, this tab shows each protection (Landlock and its ABI version,
              seccomp, no new privileges, protected hard links, the memory guard, AppArmor) and whether it is active.
            </p>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader title="Known limits" description="What the sandbox does not cover. Keep them in mind before you run code you do not trust." />
        <CardContent>
          <ul className="list-disc space-y-2 pl-5 text-sm marker:text-muted">
            {(s.limits ?? []).map((l) => (
              <li key={l}>{l}</li>
            ))}
          </ul>
        </CardContent>
      </Card>

      <Card>
        <CardHeader title="Users and ports" />
        <CardContent className="py-2">
          <dl className="divide-y divide-line">
            <Fact label="npme and nginx run as">
              <span className="font-mono text-[13px]">
                {s.run_as.uid}:{s.run_as.gid}
              </span>{" "}
              <span className="text-[13px] text-muted">(user:group, without capabilities for nginx and apps)</span>
            </Fact>
            <Fact label="User IDs of apps">
              <span className="font-mono text-[13px]">
                {s.uid_range.first}–{s.uid_range.last}
              </span>{" "}
              <span className="text-[13px] text-muted">(one user per app; files under /data/apps show these numbers on the host)</span>
            </Fact>
            <Fact label="Ports of app instances">
              <span className="font-mono text-[13px]">
                127.0.0.1:{s.port_range.first}–{s.port_range.last}
              </span>{" "}
              <span className="text-[13px] text-muted">(nginx sends requests there)</span>
            </Fact>
          </dl>
        </CardContent>
      </Card>
    </div>
  );
}

/** Protections tab of /apps: the sandbox probe (each protection with its state and reason), the known limits, users and ports. */
export function ProtectionsTab() {
  const system = useAppsSystem();
  return (
    <QueryState query={system} loading={<SkeletonRows rows={6} />}>
      {(s) => <Protections s={s} />}
    </QueryState>
  );
}
