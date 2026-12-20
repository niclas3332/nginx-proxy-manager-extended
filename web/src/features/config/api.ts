import { clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import type { components } from "../../api/schema";
import { ikey, type InstanceRef } from "../fleet/instance";

export type ConfigExport = components["schemas"]["ExportConfigOutputBody"];
export type ConfigImportResult = components["schemas"]["ImportConfigOutputBody"];
export type ConfigItem = components["schemas"]["ConfigItemBody"];
export type ConfigMessage = components["schemas"]["ConfigMessageBody"];

/** Same limit as the API (import-config: the YAML document is at most 4 MiB). */
export const maxYamlBytes = 4 * 1024 * 1024;

/** The whole instance, or one host (hostId) with the objects it uses. secrets=true needs config:export-secrets. */
export async function exportConfig(opts: { hostId?: string; secrets?: boolean }, instance: InstanceRef = null): Promise<ConfigExport> {
  const query: { host_id?: string; secrets?: boolean } = {};
  if (opts.hostId) query.host_id = opts.hostId;
  if (opts.secrets) query.secrets = true;
  return unwrap(await clientFor(instance).GET("/api/v1/config/export", { params: { query } }));
}

/**
 * Plans (dryRun) or applies a YAML document. After a real run every list of the imported kinds is invalidated, also
 * after nginx_reload_failed and config_import_partial (objects are saved then).
 */
export async function importConfig(yaml: string, dryRun: boolean, instance: InstanceRef = null): Promise<ConfigImportResult> {
  try {
    return unwrap(await clientFor(instance).POST("/api/v1/config/import", { params: { query: { dry_run: dryRun } }, body: { yaml } }));
  } finally {
    if (!dryRun) {
      const keys = [qk.hosts, qk.accessLists, qk.networks, qk.proxyProfiles, qk.certificates, qk.dnsCredentials, qk.audit];
      for (const queryKey of [...keys, qk.sites, qk.apps, qk.git, qk.notifyChannels, qk.notifyRules, qk.uptime, qk.statusPages, ["settings"]]) {
        void queryClient.invalidateQueries({ queryKey: ikey(instance, queryKey) });
        if (instance !== null) void queryClient.invalidateQueries({ queryKey });
      }
    }
  }
}

/** Saves text as a file through a temporary link (a Blob, nothing is sent to a server). */
export function downloadYaml(yaml: string, filename: string): void {
  const url = URL.createObjectURL(new Blob([yaml], { type: "application/yaml" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

/** A name that is safe as a file name: letters, digits, dot, dash, underscore. */
export function safeFileName(s: string): string {
  return s.replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "") || "host";
}
