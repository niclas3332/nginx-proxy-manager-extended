import { X } from "lucide-react";
import { Dialog as D } from "radix-ui";
import { useRef, type ReactNode } from "react";
import { Badge, type BadgeTone } from "../../components/ui/badge";
import { cn } from "../../lib/cn";
import { formatBytes, formatNumber } from "../../lib/format";
import { ruleLabel } from "../threats/labels";
import { rowHostKey, useHostName, type AnalyticsRequest, type FleetRequest } from "./api";
import type { BlockIndex } from "./blockState";
import { AddressBadge, RefusedBadge, RowBlockMenu, UABadge } from "./components/BlockBadges";
import { countryName } from "./isoNumeric";
import { deviceLabel, domainLabel, fineMs, longLivedKind, openFor } from "./labels";

/** Badge color of an HTTP status: 2xx ok, 3xx accent, 4xx warn, 5xx danger. */
export function statusTone(status: number): BadgeTone {
  if (status >= 500) return "danger";
  if (status >= 400) return "warn";
  if (status >= 300) return "accent";
  if (status >= 200) return "ok";
  return "neutral";
}

const timeFmt = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const dayTimeFmt = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit" });
// dateStyle/timeStyle cannot be combined with fractionalSecondDigits, so the parts are listed one by one.
const fullFmt = new Intl.DateTimeFormat("en-GB", {
  day: "numeric",
  month: "short",
  year: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  fractionalSecondDigits: 3,
});

/** Local time of a request: "17:05:12" today, "15 Dec, 17:05:12" on other days. */
export function requestTime(ts: number, now: number): string {
  const d = new Date(ts);
  return new Date(now).toDateString() === d.toDateString() ? timeFmt.format(d) : dayTimeFmt.format(d);
}

/** Local clock time of a request: "17:05:12". */
export function requestClock(ts: number): string {
  return timeFmt.format(new Date(ts));
}

/** Local date and time with milliseconds. */
export function requestTimeFull(ts: number): string {
  return fullFmt.format(new Date(ts));
}

function Field({ label, children, mono, help }: { label: string; children: ReactNode; mono?: boolean; help?: ReactNode }) {
  return (
    <div className="grid gap-x-4 gap-y-0.5 py-2 sm:grid-cols-[9rem_minmax(0,1fr)]">
      <dt className="text-[13px] text-muted">{label}</dt>
      <dd className="min-w-0 text-sm">
        <span className={cn("break-words", mono && "font-mono text-[13px] break-all")}>{children}</span>
        {help && <span className="mt-0.5 block text-xs text-muted">{help}</span>}
      </dd>
    </div>
  );
}

const none = <span className="text-muted">–</span>;

/** Text value, or a dash when empty. */
const text = (v: string) => (v ? v : none);

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="border-t border-line px-5 py-3 first:border-t-0">
      <h3 className="pb-1 text-[13px] font-semibold">{title}</h3>
      <dl className="divide-y divide-line/60">{children}</dl>
    </section>
  );
}

function ipHelp(r: AnalyticsRequest, now: number): string {
  switch (r.ip_state) {
    case "full":
      if (r.ip_anon_at > 0) {
        return r.ip_anon_at > now
          ? `Stored in full until ${requestTimeFull(r.ip_anon_at)}. Then the privacy level of the host shortens it to a network range (CIDR).`
          : `Due to be shortened to a network range (CIDR) since ${requestTimeFull(r.ip_anon_at)}; the next cleanup run does it.`;
      }
      return "Stored in full for as long as the request is kept.";
    case "truncated":
      return "Shortened to a network range (CIDR) by the privacy level of the host; the full address is not stored.";
    default:
      return "Not stored: the privacy level of the host keeps no IP address.";
  }
}

/** Every field of one stored request, grouped, all values as text. */
function Details({ r, now, blocks }: { r: FleetRequest; now: number; blocks?: BlockIndex }) {
  const ipInfo = blocks?.ip(r);
  const hostName = useHostName();
  return (
    <>
      <Section title="Request">
        <Field label="Time" help="Your local time.">
          {requestTimeFull(r.ts)}
        </Field>
        <Field label="Method" mono>
          {r.method}
        </Field>
        <Field label="Domain" mono>
          {r.domain === "_" ? <span className="italic">{domainLabel(r.domain)}</span> : r.domain}
        </Field>
        <Field label="Path" mono>
          {r.path}
        </Field>
        <Field label="Query string" mono help="Secret parameters (tokens, passwords, keys) are removed before storing.">
          {text(r.query)}
        </Field>
        <Field label="Host" help={r.host_id === "_" ? "No host answers this domain; nginx's default server did." : undefined}>
          {hostName(rowHostKey(r))}
        </Field>
        {r._instanceName && (
          <Field label="Instance">{r._instanceName}</Field>
        )}
        <Field label="Protocol" mono>
          {text(r.proto)}
        </Field>
        <Field label="TLS" mono>
          {text(r.tls)}
        </Field>
      </Section>
      <Section title="Answer">
        <Field label="Status">
          <span className="flex flex-wrap items-center gap-1.5">
            <Badge tone={statusTone(r.status)} className="font-mono">
              {r.status}
            </Badge>
            <RefusedBadge blocked={r.blocked} />
          </span>
        </Field>
        {r.rule && (
          <Field label="Blocking rule" help="The rule this request hit; it counts toward a block of the address.">
            {ruleLabel(r.rule)}
          </Field>
        )}
        {r.long_lived ? (
          <Field label="Connection" help="WebSocket and server-sent events connections stay open; they never count in response times.">
            Connection open for {openFor(r.request_ms)} ({longLivedKind(r.status)})
          </Field>
        ) : (
          <Field label="Response time" help="From the first byte nginx read until the answer was sent.">
            {fineMs(r.request_ms)}
          </Field>
        )}
        <Field label="Sent" help="Bytes sent to the client.">
          {formatBytes(r.bytes_out)} <span className="text-muted">({formatNumber(r.bytes_out)} bytes)</span>
        </Field>
        <Field label="Received" help="Bytes received from the client.">
          {formatBytes(r.bytes_in)} <span className="text-muted">({formatNumber(r.bytes_in)} bytes)</span>
        </Field>
        <Field label="Cache" mono help="nginx cache status, if the host caches.">
          {text(r.cache)}
        </Field>
      </Section>
      <Section title="Upstream">
        <Field label="Address" mono help="The server nginx passed the request to.">
          {text(r.upstream_addr)}
        </Field>
        <Field label="Upstream status" mono>
          {r.upstream_status > 0 ? String(r.upstream_status) : none}
        </Field>
        <Field label="Upstream time">{r.upstream_ms >= 0 ? fineMs(r.upstream_ms) : <span className="text-muted">No upstream (nginx answered itself)</span>}</Field>
        <Field label="Upstream error" help="Yes when the upstream answered with a 5xx status, or nginx could not reach it (502, 504).">
          {r.upstream_error ? "Yes" : "No"}
        </Field>
      </Section>
      <Section title="Client">
        <Field label="IP address" mono help={ipHelp(r, now)}>
          <span className="flex flex-wrap items-center gap-1.5">
            {text(r.ip)}
            {r.ip && <AddressBadge ip={r.ip} info={ipInfo} instance={r._instance} />}
            {r.ip && <RowBlockMenu ip={r.ip} instance={r._instance} info={ipInfo} />}
          </span>
        </Field>
        <Field label="Country">{r.country ? `${countryName(r.country)} (${r.country})` : none}</Field>
        <Field label="Region">{text(r.region)}</Field>
        <Field label="City">{text(r.city)}</Field>
        <Field label="Network" help="Autonomous system: the internet provider or hosting company.">
          {r.asn > 0 ? `AS${r.asn}${r.asn_org ? ` ${r.asn_org}` : ""}` : none}
        </Field>
      </Section>
      <Section title="User agent">
        <Field label="User agent" mono>
          {text(r.user_agent)}
          {blocks?.ua(r) && (
            <span className="ml-1.5 inline-flex align-middle">
              <UABadge match={blocks.ua(r)} instance={r._instance} />
            </span>
          )}
        </Field>
        <Field label="Browser">{text(r.browser)}</Field>
        <Field label="OS">{text(r.os)}</Field>
        <Field label="Device">{r.device ? deviceLabel(r.device) : none}</Field>
        <Field label="Bot">{r.bot ? "Yes" : "No"}</Field>
      </Section>
      <Section title="Referrer">
        <Field label="Referrer" mono help="The page that linked here, as the browser sent it.">
          {text(r.referrer)}
        </Field>
        <Field label="Referrer domain" mono>
          {text(r.referrer_domain)}
        </Field>
      </Section>
      <Section title="IDs">
        <Field label="Request ID" mono help="The random ID nginx gave this request.">
          {text(r.request_id)}
        </Field>
        <Field label="Cloudflare ray" mono>
          {text(r.cf_ray)}
        </Field>
        {r.id > 0 && (
          <Field label="Row ID" mono>
            {String(r.id)}
          </Field>
        )}
      </Section>
    </>
  );
}

/**
 * Side panel with all fields of one request. Open while request is set.
 * <RequestDetail request={row} now={now} onClose={() => setRow(null)} blocks={blocks} />
 * blocks: the block state of the page's rows (badges and the Block / Unblock / Allow menu of the address).
 */
export function RequestDetail({ request, now, onClose, blocks }: { request: FleetRequest | null; now: number; onClose: () => void; blocks?: BlockIndex }) {
  // The sheet opens without a Dialog trigger, so Radix does not know where focus came from: remember the opener
  // (the focused row button) and return focus there on close.
  const opener = useRef<HTMLElement | null>(null);
  return (
    <D.Root open={request !== null} onOpenChange={(o) => !o && onClose()}>
      <D.Portal>
        <D.Overlay className="fixed inset-0 z-50 bg-ink/40 animate-fade-in dark:bg-black/60" />
        <D.Content
          aria-describedby={undefined}
          onOpenAutoFocus={() => {
            opener.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
          }}
          onCloseAutoFocus={(e) => {
            const el = opener.current;
            opener.current = null;
            if (el?.isConnected) {
              e.preventDefault();
              el.focus();
            }
          }}
          className="fixed inset-y-0 right-0 z-50 flex w-[34rem] max-w-full flex-col border-l border-line bg-surface shadow-xl animate-slide-in-right"
        >
          {request && (
            <>
              <div className="flex items-start gap-3 border-b border-line px-5 py-4">
                <div className="min-w-0 flex-1">
                  <D.Title className="flex items-center gap-2 text-[15px] font-semibold">
                    <Badge tone={statusTone(request.status)} className="font-mono">
                      {request.status}
                    </Badge>
                    <span className="font-mono text-sm">{request.method}</span>
                  </D.Title>
                  <p className="mt-1 font-mono text-[13px] break-all text-muted">
                    {request.domain === "_" ? domainLabel("_") : request.domain}
                    {request.path}
                  </p>
                </div>
                <D.Close className="grid size-8 shrink-0 place-items-center rounded-md text-muted hover:bg-raised hover:text-ink" aria-label="Close details">
                  <X className="size-4" />
                </D.Close>
              </div>
              <div className="min-h-0 flex-1 overflow-y-auto pb-6">
                <Details r={request} now={now} blocks={blocks} />
              </div>
            </>
          )}
        </D.Content>
      </D.Portal>
    </D.Root>
  );
}
