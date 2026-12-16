// approve service worker (phase 2b.1 slice C): push doorbell only.
//
// deliberately NO fetch handler and NO caches. every navigation and
// every asset goes to the network, so the page oz signs from is
// always the currently deployed bytes — a service worker that could
// serve stale canonical.js would be a signing-oracle bug, not a
// performance feature. this worker exists so the phone can ring.
importScripts("/assets/push-payload.js");

self.addEventListener("install", (event) => {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener("push", (event) => {
  let raw = null;
  try { raw = event.data ? event.data.text() : null; } catch { raw = null; }
  const p = self.ApprovePush.parsePushPayload(raw, self.location.origin, Date.now());
  event.waitUntil(self.registration.showNotification(p.title, {
    body: p.body,
    tag: p.tag,
    renotify: true,
    icon: "/icons/icon-192.png",
    badge: "/icons/icon-192.png",
    data: { url: p.url, request_id: p.requestId },
  }));
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const target = self.ApprovePush.safeUrl(
    event.notification.data && event.notification.data.url,
    self.location.origin);
  const absolute = new URL(target, self.location.origin).href;
  // always a fresh window with the absolute deep link, never
  // navigate an existing one: ios dropped the ?request= query
  // that way (dec 16 2026), landing oz on the bare page with the
  // proposal nowhere in sight. a second approve window is cheap;
  // a silently lost deep link is a missed approval.
  event.waitUntil(self.clients.openWindow(absolute));
});

// if the push service rotates the subscription, re-subscribe with the
// same options so the endpoint survives where the browser allows it.
// the relay can only learn a *changed* endpoint from a fresh
// notify-code subscribe on the page (the code is the authorization),
// so a rotated endpoint still needs oz to re-enable once.
self.addEventListener("pushsubscriptionchange", (event) => {
  const options = event.oldSubscription && event.oldSubscription.options;
  if (!options) return;
  event.waitUntil(self.registration.pushManager.subscribe(options)
    .catch(() => { /* page re-enable is the fallback */ }));
});
