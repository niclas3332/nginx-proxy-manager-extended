// Query keys of all features. Features add their keys here, so invalidations find every user of a key.
export const qk = {
  version: ["system", "version"] as const,
  setupStatus: ["setup", "status"] as const,
  me: ["me"] as const,
  hosts: ["hosts"] as const,
  host: (id: string) => ["hosts", id] as const,
};
