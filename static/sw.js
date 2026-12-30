/* File Lock — File Studio Service Worker
 * Caches only non-sensitive static shell assets.
 * Never caches /api/*, /mcp*, /oauth/*, auth callbacks, or user documents.
 */
const CACHE_NAME = "file-lock-shell-v1";
const STATIC_BYPASS_PREFIXES = [
  "/api/",
  "/mcp",
  "/mcp-upload/",
  "/mcp-download/",
  "/oauth/",
  "/verify-email",
  "/reset-password",
  "/_vercel/",
];

const SHELL_FALLBACK_ASSETS = [
  "/static/icon-192.png",
  "/static/manifest.webmanifest",
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(CACHE_NAME)
      .then((cache) =>
        Promise.allSettled(
          SHELL_FALLBACK_ASSETS.map((url) =>
            fetch(url, { cache: "no-store" })
              .then((res) => (res.ok ? cache.put(url, res) : null))
              .catch(() => null)
          )
        )
      )
      .then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(
          keys
            .filter((k) => k !== CACHE_NAME && k.startsWith("file-lock-"))
            .map((k) => caches.delete(k))
        )
      )
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;

  let url;
  try {
    url = new URL(req.url);
  } catch {
    return;
  }
  if (url.origin !== self.location.origin) return;

  if (STATIC_BYPASS_PREFIXES.some((p) => url.pathname.startsWith(p))) {
    return;
  }

  // Never cache navigation URLs containing sensitive tokens/codes in query strings.
  if (req.mode === "navigate") {
    const hasAuthQuery =
      url.searchParams.has("reset_token") ||
      url.searchParams.has("verify_token") ||
      url.searchParams.has("code") ||
      url.searchParams.has("drive") ||
      url.searchParams.has("backup_drive");
    if (hasAuthQuery) return;

    event.respondWith(
      fetch(req).catch(async () => {
        const cached = await caches.match("/");
        if (cached) return cached;
        return new Response("Offline — reconnect to access File Lock.", {
          status: 503,
          headers: { "Content-Type": "text/plain; charset=utf-8" },
        });
      })
    );
    return;
  }

  if (url.pathname.startsWith("/static/")) {
    if (url.pathname.endsWith("/sw.js")) return;
    event.respondWith(
      caches.match(req).then((cached) => {
        const networkFetch = fetch(req)
          .then((res) => {
            if (res && res.ok && res.type === "basic") {
              const copy = res.clone();
              caches.open(CACHE_NAME).then((cache) => cache.put(req, copy)).catch(() => {});
            }
            return res;
          })
          .catch(() => cached);
        return cached || networkFetch;
      })
    );
  }
});
