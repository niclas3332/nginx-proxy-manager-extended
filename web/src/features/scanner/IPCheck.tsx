import { useState } from "react";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { formatDateTime } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useCheckIPBlock, type IPBlockCheck } from "./api";
import { RemoveDecisionButton } from "./RemoveDecision";

function Result({ r }: { r: IPBlockCheck }) {
  const scanner = r.scanner ?? [];
  const crowdsec = (r.crowdsec ?? []).filter((d) => d.applied);
  const lines: { key: string; text: string; decision?: { id: number; value: string } }[] = [];
  for (const b of scanner) {
    const what = b.ip.includes("/") ? `range ${b.ip}` : "its address";
    const text = `Blocked by the scanner blocker (${b.reason === "auto" ? "automatic" : "manual"} block of ${what}${b.expires_at ? `, until ${formatDateTime(b.expires_at)}` : ""}).`;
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

/** Field "Check an address": whether the scanner blocker or CrowdSec blocks it, and why. */
export function IPCheck() {
  const [input, setInput] = useState("");
  const [ip, setIp] = useState("");
  const q = useCheckIPBlock(ip);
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
        <Button type="submit" variant="secondary" pending={q.isFetching}>
          Check
        </Button>
      </form>
      {q.isError && <ProblemAlert problem={toProblem(q.error)} />}
      {q.data && <Result r={q.data} />}
    </section>
  );
}
