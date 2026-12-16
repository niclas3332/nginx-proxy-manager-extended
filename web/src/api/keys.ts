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
  /** Prefix of every analytics query (summary, timeseries, top lists). */
  analytics: ["analytics"] as const,
  analyticsQuery: (endpoint: string, params: Record<string, string>) => ["analytics", endpoint, params] as const,
  /** Country shapes of the analytics world map (a static asset, loaded once). */
  worldAtlas: ["world-atlas"] as const,
  nginxStatus: ["nginx", "status"] as const,
  nginxConfig: ["nginx", "config"] as const,
  tokens: ["tokens"] as const,
  tokenPresets: ["tokens", "presets"] as const,
  tokenScopes: ["tokens", "scopes"] as const,
  audit: ["audit"] as const,
  npmImport: ["import", "npm"] as const,
};
