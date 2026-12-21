import { useIsFetching } from "@tanstack/react-query";
import { useState } from "react";
import { useSearchParams } from "react-router";
import { qk } from "../../api/keys";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { formatDateTime } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider } from "../fleet/instance";
import { useLiveFleet } from "../fleet/lists";
import { useCheckIPBlock, type IPBlockCheck } from "./api";
import { RemoveDecisionButton } from "./RemoveDecision";

function Result({ r }: { r: IPBlockCheck }) {
  const scanner = r.scanner ?? [];
  const crowdsec = (r.crowdsec ?? []).filter((d) => d.applied);
  const lines: { key: string; text: string; decision?: { id: number; value: string } }[] = [];
  for (const b of scanner) {
    const what = b.ip.includes("/") ? `range ${b.ip}` : "its address";
    const text = `Blocked by the scanner blocker (${b.reason.startsWith("fleet:") ? (b.reason === "fleet:manual" ? "fleet, manual" : "fleet, automatic") : b.reason !== "manual" ? "automatic" : "manual"} block of ${what}${b.expires_at ? `, until ${formatDateTime(b.expires_at)}` : ""}).`;
    lines.push({ key: `s:${b.id}`, text });
  }
  for (const d of crowdsec) {
    const what = d.scope.toLowerCase() === "range" ? `range ${d.value}` : "its address";
    const verb = d.type === "captcha" ? "Gets the captcha page" : "Blocked by CrowdSec";
    lines.push({ key: `c:${d.id}`, text: `${verb} (${d.scenario || d.origin}, ${what}, until ${formatDateTime(d.until)}).`, decision: { id: d.id, value: d.value } });
  }
  const tone = r.blocked ? "danger" : r.captcha ? "warn" : "ok";
  const label = r.blocked ? "blocked" : r.captcha ? "captcha" : "not blocked";
  return (
    <div role="status" className="space-y-1 text-sm">
      <p className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-[13px]">{r.ip}</span>
        <Badge tone={tone} dot>
          {label}
        </Badge>
        {r.never_blocked && <span className="text-[13px] text-muted">This address is never blocked (loopback, trusted proxy, allow list or private network).</span>}
      </p>
      {lines.map((l) => (
        <p key={l.key} className="flex flex-wrap items-center gap-2 text-[13px]">
          <span>{l.text}</span>
          {l.decision && <RemoveDecisionButton id={l.decision.id} value={l.decision.value} />}
        </p>
      ))}
    </div>
  );
}

/** Results of every instance (a controller with All selected): one card per instance that answered. */
function AllResults({ ip }: { ip: string }) {
  const { query, instances } = useLiveFleet<IPBlockCheck>("check-ip-block", { ip }, (b) => [b as IPBlockCheck], {
    key: [...qk.scanner, "check", ip],
    retry: () => false,
  });
  if (query.isError) return <ProblemAlert problem={toProblem(query.error)} />;
  if (!query.data) return null;
  // A malformed address fails on every instance alike: one line instead of a banner per instance.
  if (query.data.length === 0 && instances?.length && instances.every((i) => i.error === "invalid_input")) {
    return <p className="text-[13px] text-danger">Enter one IPv4 or IPv6 address, for example 203.0.113.9.</p>;
  }
  return (
    <div className="space-y-3">
      <InstanceBanners instances={instances} what="the address check" />
      <div className="grid gap-3 md:grid-cols-2">
        {query.data.map((r) => (
          <div key={r._instance ?? "local"} className="rounded-lg border border-line px-3.5 py-3">
            <p className="mb-1.5 text-[13px] font-medium">{r._instanceName}</p>
            <InstanceProvider value={r._instance}>
              <Result r={r} />
            </InstanceProvider>
          </div>
        ))}
      </div>
    </div>
  );
}

function InstanceResult({ ip }: { ip: string }) {
  const q = useCheckIPBlock(ip);
  return (
    <>
      {q.isError && <ProblemAlert problem={toProblem(q.error)} />}
      {q.data && <Result r={q.data} />}
    </>
  );
}

/**
 * Field "Check an address": whether the scanner blocker or CrowdSec blocks it, and why. all (a controller with All
 * selected): the answer of every instance. ?ip= in the page URL checks that address at once (badge links of the
 * analytics views).
 */
export function IPCheck({ all }: { all: boolean }) {
  const [sp] = useSearchParams();
  const start = (sp.get("ip") ?? "").trim().slice(0, 64);
  const [input, setInput] = useState(start);
  const [ip, setIp] = useState(start);
  // The check of ip on this instance (["scanner", "check", ip]), another one (["i", id, …]) or every one (… "fleet").
  const pending =
    useIsFetching({
      predicate: (q) => {
        const k = q.queryKey;
        const i = k.indexOf("check");
        return i > 0 && k[i - 1] === "scanner" && k[i + 1] === ip;
      },
    }) > 0;
  return (
    <section aria-labelledby="ip-check-title" className="space-y-3">
      <h2 id="ip-check-title" className="text-[15px] font-semibold">
        Check an address
      </h2>
      <form
        className="flex max-w-md gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          setIp(input.trim());
        }}
      >
        <Input mono placeholder="For example 203.0.113.9" aria-label="Address to check" value={input} onChange={(e) => setInput(e.target.value)} />
        <Button type="submit" variant="secondary" pending={ip !== "" && pending}>
          Check
        </Button>
      </form>
      {ip !== "" && (all ? <AllResults ip={ip} /> : <InstanceResult ip={ip} />)}
    </section>
  );
}
