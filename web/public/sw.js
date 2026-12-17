// npme service worker: shows Web Push notifications and opens the admin UI when one is clicked.
// No fetch handler and no cache on purpose: a cached UI would break lazy chunks after an update.
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));

self.addEventListener("push", (event) => {
  let data = {};
  try {
    data = event.data ? event.data.json() : {};
  } catch {
    data = {};
  }
  if (typeof data !== "object" || data === null) data = {};
  const title = typeof data.title === "string" && data.title ? data.title : "npme";
  event.waitUntil(
    self.registration.showNotification(title, {
      body: typeof data.body === "string" ? data.body : "",
      tag: typeof data.tag === "string" && data.tag ? data.tag : undefined,
      data: { path: typeof data.path === "string" ? data.path : "/" },
      icon: "/icon-192.png",
      badge: "/icon-192.png",
      requireInteraction: data.severity === "critical",
    }),
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const p = event.notification.data && event.notification.data.path;
  // Same-origin only: the URL parser decides, so "/\\host" and "/\t/host" cannot slip through.
  let path = "/";
  try {
    const u = new URL(typeof p === "string" ? p : "/", self.location.origin);
    if (u.origin === self.location.origin) path = u.pathname + u.search + u.hash;
  } catch {
    path = "/";
  }
  event.waitUntil(
    // navigate() works only on a window this worker controls (matchAll without includeUncontrolled), so use one
    // of those; when there is none, or focus/navigate fails, open a new window.
    self.clients.matchAll({ type: "window" }).then((list) => {
      const client = list.find((c) => "focus" in c && "navigate" in c);
      if (!client) return self.clients.openWindow(path);
      return client
        .focus()
        .then((c) => c.navigate(path))
        .catch(() => self.clients.openWindow(path));
    }),
  );
});
