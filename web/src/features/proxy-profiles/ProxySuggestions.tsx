import { Info, TriangleAlert } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { Button } from "../../components/ui/button";
import { toast } from "../../components/ui/toast";
import { formatRelative } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { savedButNotLoaded } from "../../lib/useDryRunSave";
import { useCan } from "../auth/useMe";
import { listPath } from "../fleet/instance";
import { useFleetInstances, useLiveFleet, type Tagged } from "../fleet/lists";
import { proxySuggestionsKey, saveProxyProfile, savedProfileNote, type ProxySuggestion } from "./api";

type Row = Tagged<ProxySuggestion>;

const pickSuggestions = (b: unknown) => (b as { suggestions?: ProxySuggestion[] | null } | null)?.suggestions ?? [];

/** " on <instance>" when the hints of several instances are listed. */
function onInstance(s: Row, show: boolean) {
  return show ? (
    <>
      {" "}
      on <span className="font-medium">{s._instanceName}</span>
    </>
  ) : null;
}

function headerText(s: ProxySuggestion) {
  return s.header === "CF-Connecting-IP" ? "a Cloudflare header (CF-Connecting-IP)" : "a proxy header (X-Forwarded-For)";
}

/** A public address that sends forwarding headers: a warning, never a one-click trust (anyone can send these headers). */
function PublicSuggestion({ s, showInstance }: { s: Row; showInstance: boolean }) {
  return (
    <div className="flex flex-wrap items-start gap-3 rounded-lg border border-line bg-surface px-4 py-3">
      <TriangleAlert aria-hidden className="mt-0.5 size-4 shrink-0 text-warn" />
      <div className="min-w-0 flex-1 text-[13px]">
        <p>
          Requests{onInstance(s, showInstance)} from the public address <span className="font-mono">{s.address}</span> carry {headerText(s)}. Anyone on the internet can send this
          header. A trusted proxy can set any visitor address, which gets around IP rules and blocks. Only trust this address if it is your own proxy.
        </p>
        <p className="mt-1 text-xs text-muted">
          {s.requests} requests in the last 24 hours, the last {formatRelative(s.last_seen)}. If it is your proxy, add a profile by hand on the{" "}
          <Link to={listPath(s._instance, "/proxy-profiles")} className="text-accent underline-offset-2 hover:underline">
            Proxy profiles
          </Link>{" "}
          page.
        </p>
      </div>
    </div>
  );
}

function Suggestion({ s, write, showInstance }: { s: Row; write: boolean; showInstance: boolean }) {
  const [pending, setPending] = useState(false);
  const profile = s.profile;
  if (s.public || !profile) return <PublicSuggestion s={s} showInstance={showInstance} />;
  // "Trust" creates the profile on the instance that saw the requests.
  const trust = async () => {
    setPending(true);
    try {
      await saveProxyProfile(profile, undefined, false, s._instance);
      toast({ title: "Proxy profile created", description: savedProfileNote(profile.name, true) });
    } catch (e) {
      if (savedButNotLoaded(e, "proxy profile")) return;
      const p = toProblem(e);
      toast({ tone: "danger", title: p.detail ?? "The profile could not be created", description: p.hint });
    } finally {
      setPending(false);
    }
  };
  return (
    <div className="flex flex-wrap items-start gap-3 rounded-lg border border-line bg-surface px-4 py-3">
      <Info aria-hidden className="mt-0.5 size-4 shrink-0 text-accent" />
      <div className="min-w-0 flex-1 text-[13px]">
        <p>
          Requests{onInstance(s, showInstance)} from <span className="font-mono">{s.address}</span> carry {headerText(s)}, but no proxy profile trusts this address, so npme logs{" "}
          <span className="font-mono">{s.address}</span> instead of the visitor. Is this your cloudflared / proxy?
        </p>
        <p className="mt-1 text-xs text-muted">
          {s.requests} requests in the last 24 hours, the last {formatRelative(s.last_seen)}.
          {write ? ` "Trust" adds the enabled profile "${profile.name}".` : " An administrator (settings:write) can trust it."}
        </p>
      </div>
      {write && (
        <Button size="sm" variant="secondary" onClick={() => void trust()} pending={pending}>
          Trust this proxy
        </Button>
      )}
    </div>
  );
}

/**
 * Hints for proxies in front of npme that no profile trusts (Proxy profiles page and dashboard). Never trusts by
 * itself. On a controller the hints of the selected instances (under All every instance, with its name); "Trust this
 * proxy" acts on the row's instance.
 */
export function ProxySuggestions({ className }: { className?: string }) {
  const can = useCan();
  const fleet = useFleetInstances();
  const { query } = useLiveFleet<ProxySuggestion>("list-proxy-profile-suggestions", {}, pickSuggestions, {
    key: proxySuggestionsKey,
    enabled: can("hosts:read", "any"),
    refetchInterval: 60_000,
  });
  const list = query.data ?? [];
  if (list.length === 0) return null;
  const write = can("settings:write", "*");
  const showInstance = fleet.isController;
  return (
    <div className={className ?? "mb-4 space-y-2"}>
      {list.map((s) => (
        <Suggestion key={`${s._instance ?? "local"}:${s.address}`} s={s} write={write} showInstance={showInstance} />
      ))}
    </div>
  );
}
