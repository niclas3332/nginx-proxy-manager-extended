import type { CertificateInput } from "../certificates/api";
import { domainGroup, otherGroup, splitGroupBy, streamsGroup, type GroupBy } from "../../lib/domainGroup";
import { responseBody, responseValues, type ResponseValues } from "../rules/responses";
import type { Host, HostInput } from "./api";

export const kinds = [
  "proxy",
  "redirect",
  "stream",
  "dead",
  "site",
  "app",
  "admin",
  "status",
  "honeypot",
] as const;
export type Kind = (typeof kinds)[number];

export function isKind(v: unknown): v is Kind {
  return typeof v === "string" && (kinds as readonly string[]).includes(v);
}

/** all = every enabled proxy profile (null in the API), none = no profile ([]), pick = the chosen list. */
export type ProfilesMode = "all" | "none" | "pick";

export type LocationValues = {
  path: string;
  /** The location forwards to its own upstream instead of the host's. */
  own_upstream: boolean;
  scheme: string;
  forward_host: string;
  forward_port: string;
  snippet: string;
};

/** Form state of the host form. Ports are strings (input values); field names follow the API paths for field errors. */
export type HostFormValues = {
  kind: Kind;
  name: string;
  domains: string[];
  proxy: {
    scheme: string;
    forward_host: string;
    forward_port: string;
    websockets: boolean;
    block_exploits: boolean;
    caching: boolean;
    locations: LocationValues[];
  };
  redirect: {
    scheme: string;
    domain: string;
    code: string;
    preserve_path: boolean;
  };
  stream: {
    port: string;
    protocol: string;
    forward_host: string;
    forward_port: string;
  };
  site: {
    site_id: string;
    spa: boolean;
    cache_assets: boolean;
    previews: boolean;
  };
  app: { app_id: string; websockets: boolean; previews: boolean };
  /** Kind honeypot: what it answers and how long a hit bans the address. */
  honeypot: { response: HoneypotResponse; ban: HoneypotBan; status: string; site_id: string };
  /** The host's own answers to blocked addresses and limited requests (inherit = the instance's). */
  block_response: ResponseValues;
  limit_response: ResponseValues;
  /** POST /api/deploy of this host accepts deploys (kinds proxy, site, app and dead; needs a certificate). */
  deploy_endpoint: boolean;
  snippet: string;
  access_list_id: string;
  certificate_id: string;
  /**
   * Inline Let's Encrypt order (not for admin hosts): with on, saving first orders a certificate for exactly the
   * host's domains and then saves the host with it. certificate_id stays "" while on.
   */
  new_cert: {
    on: boolean;
    challenge: string;
    dns_credential_id: string;
    staging: boolean;
  };
  tls: {
    force_https: boolean;
    http2: boolean;
    hsts: boolean;
    hsts_subdomains: boolean;
  };
  network: {
    mode: string;
    network_ids: string[];
    cidrs: string[];
    deny: string;
  };
  profiles: ProfilesMode;
  proxy_profile_ids: string[];
  privacy: string;
  /** Security header preset (proxy, site and app hosts). */
  security_headers: SecurityHeaders;
  /** Every request is checked by the CrowdSec AppSec component first (proxy, site and app hosts). */
  crowdsec_appsec: boolean;
  /** DoS limits (proxy, site and app hosts; upstream only proxy and app). Numbers are input text. */
  limits: {
    rate: LimitValues & { burst: string };
    upstream_concurrency: LimitValues;
    conn_per_address: LimitValues;
  };
};

export type HoneypotResponse = "close" | "not_found" | "it_works" | "site";

/** Kinds with their own answer to blocked addresses (the block checks run on them). */
export function hasBlockResponse(kind: Kind): boolean {
  return ["proxy", "redirect", "dead", "status", "site", "app"].includes(kind);
}
export type HoneypotBan = "scanner" | "forever";

export type LimitMode = "inherit" | "off" | "own";
export type LimitValues = { mode: LimitMode; value: string };

/** Kinds with DoS limits. */
export function hasLimits(kind: Kind): boolean {
  return kind === "proxy" || kind === "site" || kind === "app";
}

/** Kinds with the upstream concurrency limit (a site has no upstream). */
export function hasUpstreamLimit(kind: Kind): boolean {
  return kind === "proxy" || kind === "app";
}

type HostLimit = { mode?: LimitMode; value?: number; burst?: number } | undefined;

const limitForm = (l: HostLimit): LimitValues => ({ mode: l?.mode ?? "inherit", value: l?.mode === "own" && l.value ? String(l.value) : "" });

/** One limit for the API: inherit is left out (omitted means inherit). */
function limitBody(l: LimitValues, burst?: string): { mode: LimitMode; value?: number; burst?: number } | undefined {
  if (l.mode === "inherit") return undefined;
  if (l.mode === "off") return { mode: "off" };
  return { mode: "own", value: Number(l.value.trim()) || 0, ...(burst !== undefined ? { burst: Number(burst.trim()) || 0 } : {}) };
}

export type SecurityHeaders = "none" | "basic" | "strict";

/** Kinds that can send a security header preset. */
export function hasSecurityHeaders(kind: Kind): boolean {
  return kind === "proxy" || kind === "site" || kind === "app";
}

/** The empty wildcard entry a preview host starts with; the user completes it (for example *.preview.example.com). */
export const previewDomain = "*.";

/** Domains and network mode after the previews switch changed: on = one wildcard entry, "everyone" becomes "local". */
export function withPreviews(
  v: Pick<HostFormValues, "domains" | "network">,
  on: boolean,
): { domains: string[]; mode: string } {
  if (!on) return { domains: v.domains, mode: v.network.mode };
  return {
    domains: [previewDomain],
    mode: v.network.mode === "everyone" ? "local" : v.network.mode,
  };
}

const portText = (n: number | undefined) => (n ? String(n) : "");
const portNumber = (s: string) => Number(s.trim()) || 0;

/** Kinds that can have a deploy endpoint. */
export function hasDeployEndpoint(kind: Kind): boolean {
  return (
    kind === "proxy" || kind === "site" || kind === "app" || kind === "dead"
  );
}

/**
 * Form values for a stored host, or the defaults of a new host of kind (default proxy). siteId preselects the site of
 * a new site host, appId the app of a new app host.
 */
export function toForm(
  h?: Host,
  kind?: Kind,
  siteId = "",
  appId = "",
  previews = false,
): HostFormValues {
  const k: Kind = h && isKind(h.kind) ? h.kind : (kind ?? "proxy");
  const p = h?.proxy;
  const r = h?.redirect;
  const s = h?.stream;
  const st = h?.site;
  const ap = h?.app;
  const ids = h?.proxy_profile_ids;
  const preview = Boolean(st?.previews || ap?.previews);
  return {
    kind: k,
    name: h?.name ?? "",
    domains:
      h?.domains ??
      (!h && previews && (k === "site" || k === "app") ? [previewDomain] : []),
    proxy: {
      scheme: p?.scheme ?? "http",
      forward_host: p?.forward_host ?? "",
      forward_port: portText(p?.forward_port),
      websockets: p?.websockets ?? false,
      block_exploits: p?.block_exploits ?? true,
      caching: p?.caching ?? false,
      locations: (p?.locations ?? []).map((l) => ({
        path: l.path,
        own_upstream: Boolean(l.forward_host || l.scheme || l.forward_port),
        scheme: l.scheme || "http",
        forward_host: l.forward_host ?? "",
        forward_port: portText(l.forward_port),
        snippet: l.snippet ?? "",
      })),
    },
    redirect: {
      scheme: r?.scheme ?? "auto",
      domain: r?.domain ?? "",
      code: String(r?.code ?? 301),
      preserve_path: r?.preserve_path ?? true,
    },
    stream: {
      port: portText(s?.port),
      protocol: s?.protocol ?? "tcp",
      forward_host: s?.forward_host ?? "",
      forward_port: portText(s?.forward_port),
    },
    site: {
      site_id: st?.site_id ?? siteId,
      spa: st?.spa ?? false,
      cache_assets: st?.cache_assets ?? true,
      previews: st?.previews ?? (!h && k === "site" && previews),
    },
    app: {
      app_id: ap?.app_id ?? appId,
      websockets: ap?.websockets ?? true,
      previews: ap?.previews ?? (!h && k === "app" && previews),
    },
    honeypot: {
      response: h?.honeypot?.response ?? "close",
      ban: h?.honeypot?.ban ?? "scanner",
      status: String(h?.honeypot?.status || 200),
      site_id: h?.honeypot?.site_id ?? "",
    },
    block_response: responseValues(h?.block_response, false, true),
    limit_response: responseValues(h?.limit_response, true, true),
    deploy_endpoint: h?.deploy_endpoint ?? false,
    snippet: h?.snippet ?? "",
    access_list_id: h?.access_list_id ?? "",
    certificate_id: h?.certificate_id ?? "",
    new_cert: { on: false, challenge: "http", dns_credential_id: "", staging: false },
    tls: {
      force_https: h?.tls?.force_https ?? false,
      http2: h?.tls?.http2 ?? true,
      hsts: h?.tls?.hsts ?? false,
      hsts_subdomains: h?.tls?.hsts_subdomains ?? false,
    },
    network: {
      // A preview host stores an empty mode, which means local.
      mode: h
        ? h.network.mode || (preview ? "local" : "everyone")
        : k === "admin" || (previews && (k === "site" || k === "app"))
          ? "local"
          : "everyone",
      network_ids: h?.network.network_ids ?? [],
      cidrs: h?.network.cidrs ?? [],
      deny: h?.network.deny || (k === "stream" ? "" : "403"),
    },
    profiles: ids == null ? "all" : ids.length === 0 ? "none" : "pick",
    proxy_profile_ids: ids ?? [],
    privacy: h?.privacy ?? "",
    security_headers: h?.security_headers ?? "none",
    crowdsec_appsec: h?.crowdsec_appsec ?? false,
    limits: {
      rate: { ...limitForm(h?.limits?.rate), burst: h?.limits?.rate?.mode === "own" ? String(h.limits.rate.burst ?? 0) : "" },
      upstream_concurrency: limitForm(h?.limits?.upstream_concurrency),
      conn_per_address: limitForm(h?.limits?.conn_per_address),
    },
  };
}

/**
 * The API body for the form values. PUT replaces the whole host, so every field is sent; only the block of the
 * chosen kind is set. Without hosts:snippets (canSnippets false) the snippets are sent empty, which keeps the stored ones.
 */
export function toBody(v: HostFormValues, canSnippets = true): HostInput {
  const snippet = (s: string) => (canSnippets ? s : "");
  const stream = v.kind === "stream";
  // A honeypot has no snippet, access list, own network or force-HTTPS/HSTS (the API refuses them) and always full privacy.
  const honeypot = v.kind === "honeypot";
  const custom = !honeypot && v.network.mode === "custom";
  const previewHost =
    (v.kind === "site" && v.site.previews) ||
    (v.kind === "app" && v.app.previews);
  const body: HostInput = {
    name: v.name.trim(),
    kind: v.kind,
    snippet: honeypot ? "" : snippet(v.snippet),
    network: {
      // A new preview host sends an empty mode (the server stores local, Ruling T11-1).
      mode: honeypot ? "everyone" : previewHost && v.network.mode === "local" ? "" : v.network.mode,
      ...(custom && {
        network_ids: v.network.network_ids,
        cidrs: v.network.cidrs,
      }),
      deny: v.network.deny,
    },
    privacy: stream ? "" : honeypot ? "full" : v.privacy,
  };
  if (!stream) {
    body.domains = v.domains;
    body.access_list_id = honeypot ? "" : v.access_list_id;
    body.certificate_id = v.certificate_id;
    body.tls = honeypot ? { ...v.tls, force_https: false, hsts: false, hsts_subdomains: false } : { ...v.tls };
  }
  // Omitted means none.
  if (hasSecurityHeaders(v.kind) && v.security_headers !== "none")
    body.security_headers = v.security_headers;
  // Omitted means off.
  if (hasSecurityHeaders(v.kind) && v.crowdsec_appsec) body.crowdsec_appsec = true;
  if (hasDeployEndpoint(v.kind))
    body.deploy_endpoint = previewHost ? false : v.deploy_endpoint;
  if (hasLimits(v.kind)) {
    const rate = limitBody(v.limits.rate, v.limits.rate.burst);
    const upstream = hasUpstreamLimit(v.kind) ? limitBody(v.limits.upstream_concurrency) : undefined;
    const conn = limitBody(v.limits.conn_per_address);
    if (rate || upstream || conn)
      body.limits = { ...(rate && { rate }), ...(upstream && { upstream_concurrency: upstream }), ...(conn && { conn_per_address: conn }) };
  }
  // Omitted means inherit.
  const block = hasBlockResponse(v.kind) ? responseBody(v.block_response) : undefined;
  if (block) body.block_response = block;
  const limit = hasLimits(v.kind) ? responseBody(v.limit_response) : undefined;
  if (limit) body.limit_response = limit;
  if (v.profiles === "none") body.proxy_profile_ids = [];
  else if (v.profiles === "pick") body.proxy_profile_ids = v.proxy_profile_ids;

  if (v.kind === "proxy") {
    const p = v.proxy;
    body.proxy = {
      scheme: p.scheme,
      forward_host: p.forward_host.trim(),
      forward_port: portNumber(p.forward_port),
      websockets: p.websockets,
      block_exploits: p.block_exploits,
      caching: p.caching,
      locations: p.locations.map((l) => ({
        path: l.path.trim(),
        ...(l.own_upstream && {
          scheme: l.scheme,
          forward_host: l.forward_host.trim(),
          forward_port: portNumber(l.forward_port),
        }),
        snippet: snippet(l.snippet),
      })),
    };
  } else if (v.kind === "redirect") {
    const r = v.redirect;
    body.redirect = {
      scheme: r.scheme,
      domain: r.domain.trim(),
      code: Number(r.code),
      preserve_path: r.preserve_path,
    };
  } else if (v.kind === "site") {
    body.site = { ...v.site, previews: v.site.previews || undefined };
  } else if (v.kind === "app") {
    body.app = { ...v.app, previews: v.app.previews || undefined };
  } else if (honeypot) {
    const hp = v.honeypot;
    body.honeypot = { response: hp.response, ban: hp.ban, ...(hp.response === "site" && { status: Number(hp.status), site_id: hp.site_id }) };
  } else if (stream) {
    const s = v.stream;
    body.stream = {
      port: portNumber(s.port),
      protocol: s.protocol,
      forward_host: s.forward_host.trim(),
      forward_port: portNumber(s.forward_port),
    };
  }
  return body;
}

/** Whether one of domains is a wildcard: Let's Encrypt allows only the DNS challenge for it. */
export function hasWildcard(domains: string[]): boolean {
  return domains.some((d) => d.trim().startsWith("*."));
}

/**
 * Name of a new certificate for domains: the first domain, with " (2)", " (3)" … when a certificate already has that
 * name (names are unique). Cut to stay within the 100 characters a name may have.
 */
export function newCertName(domains: string[], taken: string[]): string {
  const base = (domains.find((d) => d.trim() !== "")?.trim().toLowerCase() ?? "Certificate").slice(0, 90);
  const used = new Set(taken);
  if (!used.has(base)) return base;
  let n = 2;
  while (used.has(`${base} (${n})`)) n++;
  return `${base} (${n})`;
}

/**
 * The order of the inline Let's Encrypt certificate (new_cert.on), else undefined. It covers exactly the host's
 * domains; a wildcard domain forces the DNS challenge. taken: names of the existing certificates.
 */
export function newCertBody(v: HostFormValues, taken: string[]): CertificateInput | undefined {
  if (!v.new_cert.on || v.kind === "admin" || v.kind === "stream") return undefined;
  const domains = v.domains.map((d) => d.trim()).filter(Boolean);
  const dns = hasWildcard(domains) || v.new_cert.challenge === "dns";
  return {
    name: newCertName(domains, taken),
    source: "acme",
    domains,
    challenge: dns ? "dns" : "http",
    ...(dns ? { dns_credential_id: v.new_cert.dns_credential_id } : {}),
    staging: v.new_cert.staging,
    key_type: "ec256",
  };
}

/** Kinds whose form has the server snippet editor (for users with hosts:snippets). */
export function hasSnippetSection(kind: Kind): boolean {
  return (
    kind === "proxy" ||
    kind === "redirect" ||
    kind === "dead" ||
    kind === "status" ||
    kind === "site" ||
    kind === "app"
  );
}

/** Where requests come in: the domains, or ":2222/tcp" for a stream. */
export function sourceOf(v: HostFormValues): string[] {
  if (v.kind !== "stream") return v.domains;
  return v.stream.port
    ? [
        `:${v.stream.port}/${v.stream.protocol === "both" ? "tcp+udp" : v.stream.protocol}`,
      ]
    : [];
}

/**
 * Where requests go: "http://shop:8080", "https://new.example.com", "192.0.2.20:22"; "" while incomplete. A site
 * host shows "site <name>" when siteNames (site ID → name) knows the site, else "a static site"; an app host "app <name>"
 * when appNames (app ID → name) knows the app, else "an app".
 */
export function targetOf(
  v: HostFormValues,
  siteNames?: Map<string, string>,
  appNames?: Map<string, string>,
): string {
  switch (v.kind) {
    case "proxy": {
      const p = v.proxy;
      return p.forward_host
        ? `${p.scheme}://${p.forward_host}${p.forward_port ? ":" + p.forward_port : ""}`
        : "";
    }
    case "redirect": {
      const r = v.redirect;
      return r.domain
        ? `${r.scheme === "auto" ? "" : r.scheme + "://"}${r.domain}`
        : "";
    }
    case "stream":
      return v.stream.forward_host
        ? `${v.stream.forward_host}${v.stream.forward_port ? ":" + v.stream.forward_port : ""}`
        : "";
    case "dead":
      return "404 Not Found";
    case "site": {
      const name = siteNames?.get(v.site.site_id);
      return name ? `site ${name}` : "a static site";
    }
    case "app": {
      const name = appNames?.get(v.app.app_id);
      return name ? `app ${name}` : "an app";
    }
    case "admin":
      return "this admin UI";
    case "status":
      return "this status page";
    case "honeypot":
      return "a trap: any request bans the address";
  }
}

/** Fields that show a list of values in one input: an API error for "domains[2]" belongs to "domains". */
const listFields = [
  "domains",
  "network.cidrs",
  "network.network_ids",
  "proxy_profile_ids",
] as const;

export type FormFieldError = {
  /** name from fieldErrors */ raw: string;
  /** form field */ name: string;
  message: string;
};

/**
 * Maps the field errors of a problem (names as fieldErrors gives them, e.g. "network.cidrs.1") to form fields.
 * Errors of a list entry go to the list field and name the value: "192.0.2.300/24: not a valid CIDR".
 */
export function formFieldErrors(
  errors: Record<string, string>,
  v: HostFormValues,
): FormFieldError[] {
  return Object.entries(errors).map(([raw, message]) => {
    const list = listFields.find((f) => raw.startsWith(f + "."));
    if (!list) return { raw, name: raw, message };
    const idx = Number(raw.slice(list.length + 1));
    const values =
      list === "proxy_profile_ids"
        ? v.proxy_profile_ids
        : list === "network.cidrs"
          ? v.network.cidrs
          : v.network.network_ids;
    // The API sorts domains before it checks them, so an index into domains may not match the input order.
    const value = list === "domains" ? undefined : values[idx];
    return {
      raw,
      name: list,
      message: value ? `${value}: ${message}` : message,
    };
  });
}

/** Reports whether the form shows an input for the field name (so its API error is shown there). */
export function hasField(
  name: string,
  kind: Kind,
  canSnippets: boolean,
): boolean {
  const stream = kind === "stream";
  // A honeypot form shows name, domains, certificate, HTTP/2 and its own two fields only.
  if (kind === "honeypot")
    return /^honeypot\.(response|ban|status|site_id)$/.test(name) || ["name", "domains", "certificate_id", "tls.http2", "new_cert.challenge", "new_cert.dns_credential_id"].includes(name);
  if ((kind === "site" || kind === "app") && name === `${kind}.previews`)
    return true;
  if (
    name === "name" ||
    name === "network.mode" ||
    name === "network.cidrs" ||
    name === "network.network_ids"
  )
    return true;
  if (name === "snippet") return canSnippets && hasSnippetSection(kind);
  if (stream)
    return /^stream\.(port|protocol|forward_host|forward_port)$/.test(name);
  if (
    ["domains", "certificate_id", "access_list_id", "network.deny"].includes(
      name,
    )
  )
    return true;
  if (name === "privacy") return kind !== "admin";
  if (name === "deploy_endpoint") return hasDeployEndpoint(kind);
  if (name === "security_headers" || name === "crowdsec_appsec") return hasSecurityHeaders(kind);
  if (name.startsWith("block_response")) return hasBlockResponse(kind);
  if (name.startsWith("limit_response")) return hasLimits(kind);
  if (/^limits\.(rate|conn_per_address)\.(value|burst|mode)$/.test(name)) return hasLimits(kind);
  if (/^limits\.upstream_concurrency\.(value|mode)$/.test(name)) return hasUpstreamLimit(kind);
  if (name.startsWith("tls.")) return kind !== "admin";
  if (name === "new_cert.challenge" || name === "new_cert.dns_credential_id") return kind !== "admin";
  if (kind === "site") return name === "site.site_id";
  if (kind === "app") return name === "app.app_id" || name === "app.websockets";
  if (kind === "redirect") return /^redirect\.(scheme|domain|code)$/.test(name);
  if (kind === "proxy") {
    if (name === "proxy_profile_ids") return true;
    if (/^proxy\.(scheme|forward_host|forward_port)$/.test(name)) return true;
    const m =
      /^proxy\.locations\.\d+\.(path|scheme|forward_host|forward_port|snippet)$/.exec(
        name,
      );
    return m !== null && (m[1] !== "snippet" || canSnippets);
  }
  return false;
}

/** Domain group of a host by its first domain; streams and hosts without a domain name get their own groups. */
export function hostDomainGroup(h: Host, by: "domain" | "parent"): string {
  if (h.kind === "stream") return streamsGroup;
  const first = h.domains?.[0];
  return (first && domainGroup(first, by)) || otherGroup;
}

/**
 * Group names of a host for a grouping: the instance name first (host of a fleet list, `_instanceName`), then the
 * domain group. The names only; keys that stay unique per instance come from groupNested.
 */
export function hostGroups(h: Host & { _instanceName?: string }, group: GroupBy): string[] {
  const parts = splitGroupBy(group);
  const out: string[] = [];
  if (parts.instance) out.push(h._instanceName ?? "");
  if (parts.domain) out.push(hostDomainGroup(h, parts.domain));
  return out;
}

/**
 * The registrable domains a host serves (www.example.co.uk → example.co.uk), each once: the domain tabs of the hosts
 * list (a host with domains of two registrable domains is in both tabs). Streams get "Streams", hosts without a domain
 * name (IP addresses) "Other".
 */
export function hostDomainSet(h: Pick<Host, "kind" | "domains">): string[] {
  if (h.kind === "stream") return [streamsGroup];
  const out = new Set<string>();
  for (const d of h.domains ?? []) out.add(domainGroup(d, "domain") ?? otherGroup);
  if (out.size === 0) out.add(otherGroup);
  return [...out];
}

/** The domain tabs of a list: each registrable domain with its number of hosts, by name; Streams and Other last. */
export function domainTabs(hosts: Pick<Host, "kind" | "domains">[]): { name: string; count: number }[] {
  const counts = new Map<string, number>();
  for (const h of hosts) for (const d of hostDomainSet(h)) counts.set(d, (counts.get(d) ?? 0) + 1);
  const rank = (n: string) => (n === otherGroup ? 2 : n === streamsGroup ? 1 : 0);
  return [...counts]
    .map(([name, count]) => ({ name, count }))
    .sort((a, b) => rank(a.name) - rank(b.name) || a.name.localeCompare(b.name));
}
