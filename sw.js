/* AEGIS service worker.
 *
 * Strategy:
 * - App shell (page, manifest, icons): precached on install, then
 *   stale-while-revalidate so the app opens instantly and offline,
 *   while updates land in the background for the next visit.
 * - data/live-attacks.json: network-first so the threat feed is as
 *   fresh as possible, with the last cached copy as offline fallback.
 * - Only same-origin GET requests are handled; everything else
 *   (cross-origin feeds, non-GET) goes straight to the network.
 *
 * Bump VERSION whenever the shell changes to retire old caches.
 */
'use strict';

const VERSION = 'v5'; /* agent discovery: llms.txt link + meta description */
const SHELL_CACHE = 'aegis-shell-' + VERSION;
const DATA_CACHE = 'aegis-data-' + VERSION;
const CURRENT_CACHES = [SHELL_CACHE, DATA_CACHE];

const SHELL_ASSETS = [
  './',
  'index.html',
  'admin.html',
  'manifest.webmanifest',
  'icons/icon-192.png',
  'icons/icon-512.png',
  'icons/icon-maskable-512.png',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(SHELL_CACHE)
      // Cache each asset independently so one missing file cannot
      // abort the whole install.
      .then((cache) => Promise.all(SHELL_ASSETS.map((asset) =>
        cache.add(asset).catch((err) => {
          console.warn('[aegis-sw] precache failed:', asset, err);
        }))))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((names) => Promise.all(names
        .filter((name) => CURRENT_CACHES.indexOf(name) === -1)
        .map((name) => caches.delete(name))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('message', (event) => {
  if (event.data && event.data.type === 'SKIP_WAITING') {
    self.skipWaiting();
  }
});

function isLiveData(url) {
  return url.pathname.endsWith('/data/live-attacks.json');
}

function cachePut(cacheName, request, response) {
  if (!response || !response.ok) return Promise.resolve();
  const copy = response.clone();
  return caches.open(cacheName)
    .then((cache) => cache.put(request, copy))
    .catch(() => { /* quota etc.: serving the response matters more */ });
}

/* Network-first with cache fallback (live threat data). */
function networkFirst(event) {
  return fetch(event.request)
    .then((response) => {
      event.waitUntil(cachePut(DATA_CACHE, event.request, response));
      return response;
    })
    .catch(() => caches.match(event.request, { ignoreSearch: true })
      .then((cached) => cached || new Response(
        JSON.stringify({ error: 'offline: no cached live-attacks data yet' }),
        { status: 503, headers: { 'Content-Type': 'application/json' } }
      )));
}

/* Stale-while-revalidate (app shell and other same-origin assets). */
function staleWhileRevalidate(event) {
  const network = fetch(event.request)
    .then((response) => {
      event.waitUntil(cachePut(SHELL_CACHE, event.request, response));
      return response;
    });
  // Keep the background revalidation alive even when we serve cache.
  event.waitUntil(network.catch(() => {}));

  return caches.match(event.request).then((cached) => {
    if (cached) return cached;
    return network.catch(() => {
      // Offline navigation with nothing cached for this URL:
      // fall back to the precached shell so the app still opens.
      if (event.request.mode === 'navigate') {
        return caches.match('index.html')
          .then((shell) => shell || caches.match('./'));
      }
      return new Response('Offline', { status: 503 });
    });
  });
}

self.addEventListener('fetch', (event) => {
  const request = event.request;
  if (request.method !== 'GET') return;

  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;

  event.respondWith(isLiveData(url)
    ? networkFirst(event)
    : staleWhileRevalidate(event));
});
