import { describe, expect, it } from "vitest";
import { channelInput, secretsError, type FieldSpec } from "./channelForm";

const f = (name: string, o: Partial<FieldSpec> = {}): FieldSpec => ({
  name,
  label: name,
  kind: "text",
  default: "",
  help: "",
  max_length: 2048,
  options: null,
  required: false,
  secret: false,
  ...o,
});

const ntfy = [
  f("server_url", { required: true, default: "https://ntfy.sh" }),
  f("topic", { secret: true, required: true }),
  f("token", { secret: true }),
];
const telegram = [
  f("bot_token", { secret: true, required: true }),
  f("chat_id", { required: true }),
];
const webhook = [
  f("url", { secret: true, required: true }),
  f("header_value", { secret: true }),
];

const values = (values: Record<string, string>) => ({
  name: " Phone ",
  enabled: true,
  values,
});

describe("channelInput", () => {
  it("fills defaults and sends typed secrets on create", () => {
    expect(
      channelInput("ntfy", ntfy, values({ server_url: "", topic: "t" })),
    ).toEqual({
      name: "Phone",
      type: "ntfy",
      enabled: true,
      config: { server_url: "https://ntfy.sh" },
      secrets: { topic: "t" },
    });
  });
  it("sends no secrets key when all secret inputs are empty", () => {
    expect(
      channelInput(
        "ntfy",
        ntfy,
        values({
          server_url: "https://ntfy.example.test",
          topic: "",
          token: "",
        }),
      ),
    ).not.toHaveProperty("secrets");
  });
  it("sends only the typed secrets", () => {
    const body = channelInput(
      "telegram",
      telegram,
      values({ bot_token: "123:abc", chat_id: "42" }),
    );
    expect(body.secrets).toEqual({ bot_token: "123:abc" });
    expect(body.config).toEqual({ chat_id: "42" });
  });
});

describe("secretsError", () => {
  it("complains on edit when a secret is typed and a required one is empty", () => {
    expect(
      secretsError(webhook, values({ url: "", header_value: "x" }), true),
    ).toMatch(/url/);
  });
  it("is null on edit with no secret typed, or all required ones typed", () => {
    expect(secretsError(webhook, values({}), true)).toBeNull();
    expect(
      secretsError(
        webhook,
        values({ url: "https://hook.example.test", header_value: "x" }),
        true,
      ),
    ).toBeNull();
  });
  it("is always null on create", () => {
    expect(
      secretsError(webhook, values({ header_value: "x" }), false),
    ).toBeNull();
    expect(secretsError(ntfy, values({ topic: "t" }), false)).toBeNull();
  });
});
