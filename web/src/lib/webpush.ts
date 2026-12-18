/** Browser side of Web Push: service worker registration and the push subscription. */

export function pushSupported(): boolean {
  return (
    "serviceWorker" in navigator &&
    "PushManager" in window &&
    "Notification" in window &&
    window.isSecureContext
  );
}

/** The worker only shows notifications. Failures are ignored: port 8081 has a self-signed certificate. */
export async function registerServiceWorker(): Promise<void> {
  try {
    await navigator.serviceWorker.register("/sw.js", { scope: "/" });
  } catch {
    // no push on this address
  }
}

function base64urlToBytes(s: string): Uint8Array<ArrayBuffer> {
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export async function subscribeBrowser(
  publicKey: string,
): Promise<{ endpoint: string; keys: { p256dh: string; auth: string } }> {
  const permission = await Notification.requestPermission();
  if (permission === "denied") throw new Error("permission_denied");
  if (permission !== "granted") throw new Error("permission_dismissed");
  const notReady = () =>
    new Error("The service worker is not ready. Reload the page and try again.");
  let reg = await navigator.serviceWorker.getRegistration("/");
  if (!reg) throw notReady();
  if (!reg.active) {
    // Registered but still installing: wait for it, but not forever.
    let timer: ReturnType<typeof setTimeout> | undefined;
    let ready: ServiceWorkerRegistration | null;
    try {
      ready = await Promise.race([
        navigator.serviceWorker.ready,
        new Promise<null>((resolve) => {
          timer = setTimeout(() => resolve(null), 10_000);
        }),
      ]);
    } finally {
      clearTimeout(timer);
    }
    if (!ready?.active) throw notReady();
    reg = ready;
  }
  const options = {
    userVisibleOnly: true,
    applicationServerKey: base64urlToBytes(publicKey),
  };
  let sub: PushSubscription;
  try {
    sub = await reg.pushManager.subscribe(options);
  } catch (e) {
    // An existing subscription with another VAPID key blocks subscribe(): drop it and retry once.
    const existing = await reg.pushManager.getSubscription();
    if (!(e instanceof DOMException && e.name === "InvalidStateError") || !existing) throw e;
    await existing.unsubscribe();
    sub = await reg.pushManager.subscribe(options);
  }
  const json = sub.toJSON();
  if (!json.endpoint || !json.keys?.p256dh || !json.keys.auth) {
    throw new Error("incomplete_subscription");
  }
  return {
    endpoint: json.endpoint,
    keys: { p256dh: json.keys.p256dh, auth: json.keys.auth },
  };
}

async function currentSubscription(): Promise<PushSubscription | null> {
  const reg = await navigator.serviceWorker.getRegistration("/");
  return (await reg?.pushManager.getSubscription()) ?? null;
}

export async function currentEndpoint(): Promise<string | null> {
  return (await currentSubscription())?.endpoint ?? null;
}

export async function unsubscribeBrowser(): Promise<void> {
  await (await currentSubscription())?.unsubscribe();
}

/** Hex SHA-256, the form of `endpoint_hash` in the API. */
export async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(text),
  );
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/** The user blocked notifications for this site (browser settings). */
export function isPermissionDenied(e: unknown): boolean {
  return e instanceof Error && e.message === "permission_denied";
}

/** The user closed the permission prompt without an answer; asking again is possible. */
export function isPermissionDismissed(e: unknown): boolean {
  return e instanceof Error && e.message === "permission_dismissed";
}
