import type { paths } from "../../api/schema";

type ChannelTypesBody =
  paths["/api/v1/notifications/channel-types"]["get"]["responses"][200]["content"]["application/json"];
export type FieldSpec = NonNullable<
  NonNullable<ChannelTypesBody["channel_types"]>[number]["fields"]
>[number];
export type ChannelFormValues = {
  name: string;
  enabled: boolean;
  values: Record<string, string>;
};

const typed = (v: ChannelFormValues, f: FieldSpec) =>
  (v.values[f.name] ?? "").trim() !== "";

/** Request body: config from non-secret fields (defaults filled), secrets only when at least one secret field was typed. */
export function channelInput(
  type: string,
  fields: FieldSpec[],
  v: ChannelFormValues,
): {
  name: string;
  type: string;
  enabled: boolean;
  config: Record<string, string>;
  secrets?: Record<string, string>;
} {
  const config: Record<string, string> = {};
  const secrets: Record<string, string> = {};
  for (const f of fields) {
    const value = (v.values[f.name] ?? "").trim();
    if (f.secret) {
      if (value !== "") secrets[f.name] = value;
    } else {
      const withDefault = value !== "" ? value : f.default;
      if (withDefault !== "") config[f.name] = withDefault;
    }
  }
  return {
    name: v.name.trim(),
    type,
    enabled: v.enabled,
    config,
    ...(Object.keys(secrets).length > 0 ? { secrets } : {}),
  };
}

/**
 * Error text on edit when at least one secret field is typed and a required secret field is empty (the server
 * replaces all secrets, so the empty required one would be lost); null otherwise and always null on create
 * (required fields are checked by the form itself).
 */
export function secretsError(
  fields: FieldSpec[],
  v: ChannelFormValues,
  editing: boolean,
): string | null {
  if (!editing) return null;
  const secretFields = fields.filter((f) => f.secret);
  if (!secretFields.some((f) => typed(v, f))) return null;
  const missing = secretFields
    .filter((f) => f.required && !typed(v, f))
    .map((f) => f.label);
  if (missing.length === 0) return null;
  return `Secrets are replaced together: enter ${missing.join(", ")} again too, or leave all secret fields empty to keep the stored ones.`;
}
