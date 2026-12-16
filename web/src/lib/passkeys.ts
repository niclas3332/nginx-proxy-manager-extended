// Glue between the server's WebAuthn JSON and navigator.credentials. No passkey data is stored in the browser.

type Json = Record<string, unknown>;

// Typed loosely: the JSON helpers are missing in older browsers and in some TypeScript DOM libraries.
type PKC = {
  parseCreationOptionsFromJSON?: (o: unknown) => unknown;
  parseRequestOptionsFromJSON?: (o: unknown) => unknown;
};

function pkc(): PKC | undefined {
  return typeof window === "undefined" ? undefined : (window as unknown as { PublicKeyCredential?: PKC }).PublicKeyCredential;
}

/** True when the browser can run passkey ceremonies (WebAuthn available). */
export function passkeysSupported(): boolean {
  return pkc() !== undefined && typeof navigator !== "undefined" && !!navigator.credentials;
}

export function b64urlToBuffer(s: string): ArrayBuffer {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "=");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

export function bufferToB64url(buf: ArrayBuffer | null | undefined): string | undefined {
  if (!buf) return undefined;
  let bin = "";
  for (const b of new Uint8Array(buf)) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function publicKeyOf(options: unknown): Json {
  const pk = (options as { publicKey?: Json } | null)?.publicKey;
  if (!pk || typeof pk !== "object") throw new Error("The server sent invalid passkey options.");
  return pk;
}

function descriptors(list: unknown): unknown {
  if (!Array.isArray(list)) return list;
  return list.map((d: Json) => ({ ...d, id: b64urlToBuffer(String(d.id)) }));
}

function creationOptions(pk: Json): unknown {
  const parse = pkc()?.parseCreationOptionsFromJSON;
  if (parse) return parse.call(pkc(), pk);
  const user = pk.user as Json;
  return {
    ...pk,
    challenge: b64urlToBuffer(String(pk.challenge)),
    user: { ...user, id: b64urlToBuffer(String(user.id)) },
    excludeCredentials: descriptors(pk.excludeCredentials),
  };
}

function requestOptions(pk: Json): unknown {
  const parse = pkc()?.parseRequestOptionsFromJSON;
  if (parse) return parse.call(pkc(), pk);
  return { ...pk, challenge: b64urlToBuffer(String(pk.challenge)), allowCredentials: descriptors(pk.allowCredentials) };
}

function credentialJSON(cred: unknown): unknown {
  const c = cred as PublicKeyCredential & { toJSON?: () => unknown };
  if (typeof c.toJSON === "function") return c.toJSON();
  const r = c.response as unknown as {
    clientDataJSON: ArrayBuffer;
    attestationObject?: ArrayBuffer;
    getTransports?: () => string[];
    authenticatorData?: ArrayBuffer;
    signature?: ArrayBuffer;
    userHandle?: ArrayBuffer | null;
  };
  const response: Json = { clientDataJSON: bufferToB64url(r.clientDataJSON) };
  if (r.attestationObject) {
    response.attestationObject = bufferToB64url(r.attestationObject);
    response.transports = r.getTransports?.() ?? [];
  } else {
    response.authenticatorData = bufferToB64url(r.authenticatorData);
    response.signature = bufferToB64url(r.signature);
    response.userHandle = bufferToB64url(r.userHandle);
  }
  return {
    id: c.id,
    rawId: bufferToB64url(c.rawId),
    type: c.type,
    authenticatorAttachment: c.authenticatorAttachment ?? undefined,
    clientExtensionResults: c.getClientExtensionResults(),
    response,
  };
}

async function run<T>(fn: () => Promise<T | null>): Promise<T> {
  try {
    const cred = await fn();
    if (!cred) throw new Error("The browser returned no passkey.");
    return cred;
  } catch (e) {
    if (e instanceof DOMException && (e.name === "NotAllowedError" || e.name === "AbortError")) throw new Error("Cancelled", { cause: e });
    throw e;
  }
}

/** options = server `options` ({publicKey}); returns the credential as JSON for the server. */
export async function createPasskey(options: unknown): Promise<unknown> {
  const publicKey = creationOptions(publicKeyOf(options)) as PublicKeyCredentialCreationOptions;
  return credentialJSON(await run(() => navigator.credentials.create({ publicKey })));
}

export async function getPasskey(options: unknown): Promise<unknown> {
  const publicKey = requestOptions(publicKeyOf(options)) as PublicKeyCredentialRequestOptions;
  return credentialJSON(await run(() => navigator.credentials.get({ publicKey })));
}

/** True for the "Cancelled" error of createPasskey/getPasskey (user closed the browser dialog). */
export function isCancelled(e: unknown): boolean {
  return e instanceof Error && !("problem" in e) && e.message === "Cancelled";
}
