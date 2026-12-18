import { Info } from "lucide-react";
import { useState } from "react";
import { Button } from "../../components/ui/button";
import { toast } from "../../components/ui/toast";
import { formatRelative } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { savedButNotLoaded } from "../../lib/useDryRunSave";
import { useCan } from "../auth/useMe";
import { saveProxyProfile, useProxySuggestions, type ProxySuggestion } from "./api";

function headerText(s: ProxySuggestion) {
  return s.header === "CF-Connecting-IP" ? "a Cloudflare header (CF-Connecting-IP)" : "a proxy header (X-Forwarded-For)";
}

function Suggestion({ s, write }: { s: ProxySuggestion; write: boolean }) {
  const [pending, setPending] = useState(false);
  const trust = async () => {
    setPending(true);
    try {
      await saveProxyProfile(s.profile, undefined, false);
      toast({ title: "Proxy profile created", description: s.profile.name });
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
          Requests from <span className="font-mono">{s.address}</span> carry {headerText(s)}, but no proxy profile trusts this address, so npme logs{" "}
          <span className="font-mono">{s.address}</span> instead of the visitor. Is this your cloudflared / proxy?
        </p>
        <p className="mt-1 text-xs text-muted">
          {s.requests} requests in the last 24 hours, the last {formatRelative(s.last_seen)}.
          {write ? ` "Trust" adds the enabled profile "${s.profile.name}".` : " An administrator (settings:write) can trust it."}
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

/** Hints for proxies in front of npme that no profile trusts (Proxy profiles page and dashboard). Never trusts by itself. */
export function ProxySuggestions({ className }: { className?: string }) {
  const can = useCan();
  const suggestions = useProxySuggestions(can("hosts:read", "any"));
  const list = suggestions.data ?? [];
  if (list.length === 0) return null;
  const write = can("settings:write", "*");
  return (
    <div className={className ?? "mb-4 space-y-2"}>
      {list.map((s) => (
        <Suggestion key={s.address} s={s} write={write} />
      ))}
    </div>
  );
}
