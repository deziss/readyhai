/*
 * ReadyHai service worker.
 *
 * This app's whole purpose is live, truthful security data, so the caching policy is deliberately
 * narrow, and the first rule is: /api and /docs are NEVER cached. A stale scan result presented as
 * current would be exactly the kind of lie this product exists to prevent. With no network, a
 * navigation gets the offline shell, and an API call simply fails so the view can say so.
 *
 * What IS cached:
 *   - the offline shell, precached at install;
 *   - hashed build assets (/_next/static/**), immutable by construction;
 *   - same-origin other GETs (icons, fonts): stale-while-revalidate.
 */

const VERSION = "readyhai-v1";
const SHELL_CACHE = VERSION + "-shell";
const STATIC_CACHE = VERSION + "-static";
const RUNTIME_CACHE = VERSION + "-runtime";
const OFFLINE_URL = "/offline";

self.addEventListener("install", function (event) {
  event.waitUntil(
    caches
      .open(SHELL_CACHE)
      .then(function (cache) {
        return cache.addAll([OFFLINE_URL]);
      })
      .then(function () {
        return self.skipWaiting();
      })
  );
});

self.addEventListener("activate", function (event) {
  event.waitUntil(
    caches
      .keys()
      .then(function (keys) {
        return Promise.all(
          keys
            .filter(function (k) {
              return k.indexOf(VERSION) !== 0;
            })
            .map(function (k) {
              return caches.delete(k);
            })
        );
      })
      .then(function () {
        return self.clients.claim();
      })
  );
});

function isHashedStatic(url) {
  return url.pathname.indexOf("/_next/static/") === 0;
}

// Live data and the docs routes must always come from the server: a cached verdict is a lie.
function isDynamicData(url) {
  return url.pathname.indexOf("/api/") === 0 || url.pathname.indexOf("/docs") === 0;
}

self.addEventListener("fetch", function (event) {
  var request = event.request;
  if (request.method !== "GET") return;

  var url = new URL(request.url);
  if (url.origin !== self.location.origin) return; // same-origin only: never proxy third parties
  if (isDynamicData(url)) return;

  if (request.mode === "navigate") {
    event.respondWith(navigateWithFallback(request));
    return;
  }
  if (isHashedStatic(url)) {
    event.respondWith(cacheFirst(request, STATIC_CACHE));
    return;
  }
  event.respondWith(staleWhileRevalidate(request, RUNTIME_CACHE));
});

function navigateWithFallback(request) {
  return fetch(request).catch(function () {
    return caches.match(OFFLINE_URL).then(function (cached) {
      return (
        cached ||
        new Response("ReadyHai is offline and the offline page is not cached yet.", {
          status: 503,
          headers: { "Content-Type": "text/plain" },
        })
      );
    });
  });
}

function cacheFirst(request, cacheName) {
  return caches.open(cacheName).then(function (cache) {
    return cache.match(request).then(function (hit) {
      if (hit) return hit;
      return fetch(request).then(function (fresh) {
        if (fresh && fresh.status === 200 && fresh.type === "basic") cache.put(request, fresh.clone());
        return fresh;
      });
    });
  });
}

function staleWhileRevalidate(request, cacheName) {
  return caches.open(cacheName).then(function (cache) {
    var refresh = fetch(request)
      .then(function (fresh) {
        if (fresh && fresh.status === 200 && fresh.type === "basic") cache.put(request, fresh.clone());
        return fresh;
      })
      .catch(function () {
        return null;
      });
    return cache.match(request).then(function (hit) {
      return hit || refresh || fetch(request);
    });
  });
}
