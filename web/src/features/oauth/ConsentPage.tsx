import { ShieldAlert } from "lucide-react";
import { useState } from "react";
import { useSearchParams } from "react-router";
import { ApiError } from "../../api/client";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
import { Select } from "../../components/ui/select";
import { ProblemAlert } from "../../components/ProblemAlert";
import { toProblem } from "../../lib/problem";
import { AuthFrame } from "../auth/LoginPage";
import { useTokenPresets, useTokenScopes } from "../tokens/api";
import { useDecideOAuthRequest, useOAuthRequest, type OAuthRequest } from "./api";
import { lifetimeOptions, preselect, redirectHost } from "./consent";

function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid grid-cols-[7.5rem_1fr] gap-x-3 text-sm">
      <dt className="text-muted">{label}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </div>
  );
}

function ConsentForm({ request }: { request: OAuthRequest }) {
  const scopes = useTokenScopes();
  const presets = useTokenPresets();
  const decide = useDecideOAuthRequest(request.id);
  const requested = request.requested_scopes ?? [];
  const sensitive = new Set(scopes.data?.filter((s) => s.sensitive).map((s) => s.scope));
  const known = new Set(scopes.data?.map((s) => s.scope));
  const preset = presets.data?.find((p) => p.id === "ai-agent")?.grants?.map((g) => g.scope) ?? [];
  const ready = scopes.data !== undefined && presets.data !== undefined;
  const initial = ready ? preselect(requested, known, sensitive, preset) : (request.preselected_scopes ?? []);
  // Scopes the user changed; until the first change the preselection is used.
  const [picked, setPicked] = useState<string[] | null>(null);
  const [days, setDays] = useState(String(lifetimeOptions.find((o) => o.default)?.days ?? 90));
  const selected = picked ?? initial;
  // What is offered: the requested known scopes, or the preset when the client asked for no npme scope.
  const offered = [...new Set([...(ready ? requested.filter((s) => known.has(s)) : requested), ...initial])].sort(
    (a, b) => Number(sensitive.has(a)) - Number(sensitive.has(b)) || a.localeCompare(b),
  );
  const c = request.client;
  const busy = decide.isPending;
  const toggle = (s: string, on: boolean) => setPicked(on ? [...selected, s] : selected.filter((x) => x !== s));
  const problem = decide.error ? toProblem(decide.error) : null;

  return (
    <div className="space-y-5">
      <dl className="space-y-2 rounded-lg border border-line bg-surface px-3.5 py-3">
        <Fact label="Client">
          <span className="font-medium">{c.name || "(no name)"}</span>{" "}
          {c.kind === "confidential" ? <Badge tone="ok">created in npme, with secret</Badge> : <Badge tone="warn">name not verified</Badge>}
        </Fact>
        {c.kind === "cimd" && c.verified_host && (
          <Fact label="Verified host">
            <span className="font-mono text-[13px]">{c.verified_host}</span>
          </Fact>
        )}
        <Fact label="Returns to">
          <span className="font-mono text-[13px]">{c.redirect_host || redirectHost(c.redirect_uri)}</span>
        </Fact>
        {c.client_uri && (
          <Fact label="Home page">
            <span className="font-mono text-[13px]">{c.client_uri}</span>
          </Fact>
        )}
        <Fact label="Access to">
          <span className="font-mono text-[13px]">{request.resource}</span>
        </Fact>
      </dl>
      {c.localhost_only && (
        <p className="rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-2.5 text-[13px]">
          This client runs on the computer you are using. Approve only a connection you started here yourself.
        </p>
      )}
      <fieldset className="space-y-2">
        <legend className="mb-1 text-sm font-medium">Allow these permissions</legend>
        {offered.length === 0 && <p className="text-sm text-muted">No permissions to give.</p>}
        {offered.map((s) => (
          <div key={s} className="flex items-center gap-2">
            <Checkbox id={`scope-${s}`} checked={selected.includes(s)} onCheckedChange={(v) => toggle(s, v === true)} disabled={busy} />
            <label htmlFor={`scope-${s}`} className="flex items-center gap-1.5 font-mono text-[13px]">
              {sensitive.has(s) && <ShieldAlert className="size-3.5 text-warn" aria-hidden />}
              {s}
              {sensitive.has(s) && <span className="font-sans text-xs text-warn"> sensitive</span>}
            </label>
          </div>
        ))}
        {(request.unknown_scopes?.length ?? 0) > 0 && (
          <p className="text-[13px] text-muted">Ignored, npme does not know them: {request.unknown_scopes?.join(", ")}</p>
        )}
        <p className="text-[13px] text-muted">The client gets these permissions on all resources, never more than you have yourself.</p>
      </fieldset>
      <div>
        <label htmlFor="lifetime" className="mb-1.5 block text-sm font-medium">
          Access lasts
        </label>
        <Select
          id="lifetime"
          value={days}
          onValueChange={setDays}
          options={lifetimeOptions.map((o) => ({ value: String(o.days), label: o.label }))}
          disabled={busy}
          className="max-w-48"
        />
        <p className="mt-1.5 text-[13px] text-muted">You can revoke it earlier on the Tokens page.</p>
      </div>
      <ProblemAlert problem={problem} />
      <div className="flex flex-wrap gap-2">
        <Button
          pending={decide.isPending && decide.variables?.approve === true}
          disabled={busy || selected.length === 0}
          onClick={() => decide.mutate({ approve: true, scopes: selected, days: Number(days) })}
        >
          Approve
        </Button>
        <Button variant="secondary" disabled={busy} pending={decide.isPending && decide.variables?.approve === false} onClick={() => decide.mutate({ approve: false })}>
          Deny
        </Button>
      </div>
    </div>
  );
}

/** Consent page of an MCP client's OAuth request (outside the app shell). */
export function ConsentPage() {
  const [params] = useSearchParams();
  const id = params.get("request") ?? "";
  const request = useOAuthRequest(id);
  const err = request.error ? toProblem(request.error) : null;
  const status = request.error instanceof ApiError ? request.error.status : 0;
  let body: React.ReactNode;
  if (id === "" || err?.code === "oauth_request_missing") {
    body = <p className="text-sm">This request expired. Start the connection in your MCP client again.</p>;
  } else if (err?.code === "oauth_unavailable" || status === 409) {
    body = (
      <div className="space-y-3">
        <p className="text-sm">Open npme through its admin domain to connect an MCP client.</p>
        <ProblemAlert problem={err} />
      </div>
    );
  } else if (err) {
    body = <ProblemAlert problem={err} />;
  } else if (request.data) {
    body = <ConsentForm request={request.data} />;
  } else {
    body = <p className="text-sm text-muted">Loading…</p>;
  }
  return (
    <AuthFrame title="Connect an MCP client" description="An MCP client asks for access to npme in your name.">
      {body}
    </AuthFrame>
  );
}
