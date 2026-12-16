// Query keys of all features. Features add their keys here, so invalidations find every user of a key.
export const qk = {
  version: ["system", "version"] as const,
  setupStatus: ["setup", "status"] as const,
  me: ["me"] as const,
  hosts: ["hosts"] as const,
  host: (id: string) => ["hosts", id] as const,
  accessLists: ["access-lists"] as const,
  accessList: (id: string) => ["access-lists", id] as const,
  networks: ["networks"] as const,
  proxyProfiles: ["proxy-profiles"] as const,
  certificates: ["certificates"] as const,
  certificate: (id: string) => ["certificates", id] as const,
  dnsCredentials: ["dns-credentials"] as const,
  dnsProviders: ["dns-providers"] as const,
  analyticsSettings: ["settings", "analytics"] as const,
};
