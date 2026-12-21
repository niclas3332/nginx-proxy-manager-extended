import { describe, expect, it } from "vitest";
import type { Host, HostInput } from "./api";
import { domainTabs, hostGroups, toBody, toForm, withPreviews } from "./model";

const meta = {
  id: "h1",
  enabled: true,
  created_at: "2026-12-16T12:00:00Z",
  updated_at: "2026-12-16T12:00:00Z",
};
const tls = {
  force_https: true,
  http2: true,
  hsts: true,
  hsts_subdomains: false,
};

const hosts: Record<string, Host> = {
  proxy: {
    ...meta,
    name: "Shop",
    kind: "proxy",
    domains: ["shop.example.com", "www.shop.example.com"],
    proxy: {
      scheme: "http",
      forward_host: "shop",
      forward_port: 8080,
      websockets: true,
      block_exploits: true,
      caching: false,
      locations: [
        {
          path: "/api",
          scheme: "https",
          forward_host: "192.0.2.10",
          forward_port: 8443,
          snippet: "",
        },
        { path: "/static", snippet: "expires 1d;" },
      ],
    },
    snippet: "client_max_body_size 50m;",
    access_list_id: "al1",
    certificate_id: "c1",
    tls,
    network: {
      mode: "custom",
      network_ids: ["n1"],
      cidrs: ["192.0.2.0/24"],
      deny: "404",
    },
    proxy_profile_ids: ["p1", "p2"],
    privacy: "anonymous",
    deploy_endpoint: true,
  },
  redirect: {
    ...meta,
    name: "Old shop",
    kind: "redirect",
    domains: ["old.example.com"],
    redirect: {
      scheme: "https",
      domain: "shop.example.com",
      code: 308,
      preserve_path: true,
    },
    snippet: "",
    access_list_id: "",
    certificate_id: "",
    tls: {
      force_https: false,
      http2: true,
      hsts: false,
      hsts_subdomains: false,
    },
    network: { mode: "everyone", deny: "403" },
    proxy_profile_ids: null,
    privacy: "",
  },
  stream: {
    ...meta,
    name: "SSH",
    kind: "stream",
    stream: {
      port: 2222,
      protocol: "both",
      forward_host: "192.0.2.20",
      forward_port: 22,
    },
    snippet: "",
    network: { mode: "local", deny: "" },
    proxy_profile_ids: [],
    privacy: "",
  },
  dead: {
    ...meta,
    name: "Parked",
    kind: "dead",
    domains: ["parked.example.com"],
    snippet: "",
    access_list_id: "",
    certificate_id: "c2",
    tls,
    network: { mode: "vpn", deny: "close" },
    proxy_profile_ids: null,
    privacy: "off",
    deploy_endpoint: false,
  },
  admin: {
    ...meta,
    name: "Admin",
    kind: "admin",
    domains: ["admin.example.test"],
    snippet: "",
    access_list_id: "al1",
    certificate_id: "c3",
    tls: {
      force_https: false,
      http2: false,
      hsts: false,
      hsts_subdomains: false,
    },
    network: { mode: "local", deny: "403" },
    proxy_profile_ids: null,
    privacy: "",
  },
  site: {
    ...meta,
    name: "Docs",
    kind: "site",
    domains: ["docs.example.com"],
    site: { site_id: "s1", spa: true, cache_assets: false },
    snippet: "",
    access_list_id: "",
    certificate_id: "c4",
    tls,
    network: { mode: "everyone", deny: "403" },
    proxy_profile_ids: null,
    privacy: "",
    deploy_endpoint: true,
  },
  app: {
    ...meta,
    name: "Shop app",
    kind: "app",
    domains: ["app.example.com"],
    app: { app_id: "a1", websockets: false },
    snippet: "",
    access_list_id: "",
    certificate_id: "c5",
    tls,
    network: { mode: "everyone", deny: "403" },
    proxy_profile_ids: null,
    privacy: "",
    deploy_endpoint: false,
  },
};

/** The writable fields of a stored host: what a PUT must send to keep it unchanged. */
function inputOf(h: Host): HostInput {
  const input: Record<string, unknown> = { ...h };
  for (const k of ["id", "enabled", "created_at", "updated_at"])
    delete input[k];
  if (h.proxy_profile_ids === null) delete input.proxy_profile_ids;
  return input as HostInput;
}

describe("toBody", () => {
  it("sends only the proxy block for a proxy host", () => {
    const b = toBody({
      ...toForm(undefined, "proxy"),
      name: "x",
      domains: ["x.example.com"],
    });
    expect(b.proxy).toBeDefined();
    expect(b).not.toHaveProperty("redirect");
    expect(b).not.toHaveProperty("stream");
    expect(b).not.toHaveProperty("site");
  });

  it("sends only the app block for an app host", () => {
    const b = toBody(toForm(hosts.app));
    expect(b.app).toEqual({ app_id: "a1", websockets: false });
    expect(b).not.toHaveProperty("proxy");
    expect(b).not.toHaveProperty("site");
  });

  it("preselects the app of a new app host", () => {
    expect(toForm(undefined, "app", "", "a1").app.app_id).toBe("a1");
  });

  it("omits domains, tls and certificate_id for a stream host", () => {
    const b = toBody({
      ...toForm(undefined, "stream"),
      domains: ["x.example.com"],
      certificate_id: "c1",
    });
    expect(b.stream).toBeDefined();
    expect(b).not.toHaveProperty("domains");
    expect(b).not.toHaveProperty("tls");
    expect(b).not.toHaveProperty("certificate_id");
  });

  it("maps the proxy profile choice", () => {
    const v = { ...toForm(), proxy_profile_ids: ["p1"] };
    expect(toBody({ ...v, profiles: "all" })).not.toHaveProperty(
      "proxy_profile_ids",
    );
    expect(toBody({ ...v, profiles: "none" }).proxy_profile_ids).toEqual([]);
    expect(toBody({ ...v, profiles: "pick" }).proxy_profile_ids).toEqual([
      "p1",
    ]);
  });

  for (const [kind, host] of Object.entries(hosts)) {
    it(`round trip keeps a ${kind} host unchanged`, () => {
      expect(toBody(toForm(host))).toEqual(inputOf(host));
    });
  }
});

describe("preview hosts", () => {
  it("round-trips a site host with previews (stored empty mode = local)", () => {
    const host = {
      ...hosts.site,
      site: { site_id: "s1", spa: false, cache_assets: true, previews: true },
      domains: ["*.preview.example.com"],
      network: { mode: "", deny: "403" },
      deploy_endpoint: false,
    };
    const form = toForm(host);
    expect(form.site.previews).toBe(true);
    expect(form.network.mode).toBe("local");
    expect(toBody(form)).toEqual(inputOf(host));
  });

  it("starts a preview host with a wildcard domain and network local, and sends an empty mode", () => {
    const form = toForm(undefined, "site", "s1", "", true);
    expect(form.domains).toEqual(["*."]);
    expect(form.network.mode).toBe("local");
    expect(toBody({ ...form, name: "p" }).network?.mode).toBe("");
  });

  it("withPreviews turns everyone into local and keeps other modes", () => {
    const v = toForm(undefined, "app");
    expect(withPreviews(v, true)).toEqual({ domains: ["*."], mode: "local" });
    expect(
      withPreviews({ ...v, network: { ...v.network, mode: "vpn" } }, true).mode,
    ).toBe("vpn");
  });
});

describe("hostGroups", () => {
  const tagged = (h: Host, name: string) => ({ ...h, _instance: "i1", _instanceName: name });
  it("returns the instance name, then the domain group", () => {
    expect(hostGroups(tagged(hosts.proxy, "edge"), "instance-domain")).toEqual(["edge", "example.com"]);
    expect(hostGroups(tagged(hosts.proxy, "edge"), "instance-parent")).toEqual(["edge", "example.com"]);
  });
  it("returns only the part the grouping asks for", () => {
    expect(hostGroups(tagged(hosts.proxy, "edge"), "instance")).toEqual(["edge"]);
    expect(hostGroups(tagged(hosts.proxy, "edge"), "domain")).toEqual(["example.com"]);
    expect(hostGroups(tagged(hosts.proxy, "edge"), "none")).toEqual([]);
  });
});

describe("domainTabs", () => {
  it("counts each host under every registrable domain it serves, Streams and Other last", () => {
    const tabs = domainTabs([
      { kind: "proxy", domains: ["a.example.com", "www.example.org"] },
      { kind: "proxy", domains: ["example.com"] },
      { kind: "proxy", domains: ["192.0.2.1"] },
      { kind: "stream", domains: [] },
      { kind: "redirect", domains: ["shop.example.co.uk"] },
    ]);
    expect(tabs).toEqual([
      { name: "example.co.uk", count: 1 },
      { name: "example.com", count: 2 },
      { name: "example.org", count: 1 },
      { name: "Streams", count: 1 },
      { name: "Other", count: 1 },
    ]);
  });
});
