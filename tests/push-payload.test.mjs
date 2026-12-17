// push payload handling: loads assets/push-payload.js in a vm exactly
// as sw.js importScripts it, so the tested code is the shipped code.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const src = readFileSync(new URL("../assets/push-payload.js", import.meta.url), "utf8");
const sandbox = { URL }; // url exists in the sw global scope
vm.createContext(sandbox);
vm.runInContext(src, sandbox);
const { parsePushPayload, safeUrl } = sandbox.ApprovePush;
const ORIGIN = "https://approve.casuconsulto.click";
const NOW = Date.parse("2026-12-16T08:00:00Z");

test("contract payload: title/body/url/request_id/expires_at", () => {
  const p = parsePushPayload(JSON.stringify({
    title: "approval requested",
    body: "U on c:/users/oz/scratch",
    url: "https://approve.casuconsulto.click/?request=req-1",
    request_id: "req-1",
    expires_at: "2026-12-16T08:05:00Z",
  }), ORIGIN, NOW);
  assert.equal(p.title, "approval requested");
  assert.equal(p.body, "U on c:/users/oz/scratch");
  assert.equal(p.url, "/?request=req-1");
  assert.equal(p.requestId, "req-1");
  assert.equal(p.tag, "approve-req-1");
  assert.equal(p.expired, false);
});

test("relative url kept; cross-origin url never opened", () => {
  assert.equal(safeUrl("/?request=req-2", ORIGIN), "/?request=req-2");
  assert.equal(safeUrl("https://evil.example/?request=req-2", ORIGIN), "/");
  assert.equal(safeUrl("//evil.example/x", ORIGIN), "/");
  assert.equal(safeUrl("javascript:alert(1)", ORIGIN), "/");
  assert.equal(safeUrl("", ORIGIN), "/");
  assert.equal(safeUrl(undefined, ORIGIN), "/");
  assert.equal(safeUrl(null, ORIGIN), "/");
});

test("malformed or empty payload still rings a generic bell", () => {
  for (const raw of [null, "", "not json", "[]", "42", "{}"]) {
    const p = parsePushPayload(raw, ORIGIN, NOW);
    assert.equal(p.title, "approval requested", String(raw));
    assert.match(p.body, /nothing is approved until your passkey signs/);
    assert.equal(p.url, "/");
    assert.equal(p.tag, "approve");
    assert.equal(p.expired, false);
  }
});

test("expired proposal says so on the notification", () => {
  const p = parsePushPayload(JSON.stringify({
    title: "approval requested",
    body: "U on c:/x",
    url: "/?request=req-3",
    request_id: "req-3",
    expires_at: "2026-12-16T07:59:00Z",
  }), ORIGIN, NOW);
  assert.equal(p.expired, true);
  assert.equal(p.title, "approval request expired");
  assert.match(p.body, /nothing was granted/);
  assert.equal(p.url, "/?request=req-3"); // tap still lands on the page
});

test("wrong-typed fields fall back instead of breaking the bell", () => {
  const p = parsePushPayload(JSON.stringify({
    title: 7, body: null, url: 42, request_id: "", expires_at: "whenever",
  }), ORIGIN, NOW);
  assert.equal(p.title, "approval requested");
  assert.equal(p.url, "/");
  assert.equal(p.requestId, null);
  assert.equal(p.expired, false);
});

test("deck payload: ?deck= deep link kept verbatim, same-origin only", () => {
  const p = parsePushPayload(JSON.stringify({
    title: "deck card waiting",
    body: "mcp request: hub-update — veto window 120s",
    url: "https://approve.casuconsulto.click/?deck=9f2ac41bd8074e55a1c0d3e6f708192a",
    request_id: "9f2ac41bd8074e55a1c0d3e6f708192a",
    expires_at: "2026-12-16T08:02:00Z",
  }), ORIGIN, NOW);
  assert.equal(p.url, "/?deck=9f2ac41bd8074e55a1c0d3e6f708192a");
  assert.equal(p.title, "deck card waiting");
  assert.equal(p.expired, false);
  assert.equal(safeUrl("/?deck=abc123", ORIGIN), "/?deck=abc123");
  assert.equal(safeUrl("https://evil.example/?deck=abc123", ORIGIN), "/");
});

test("deck payload without title/body gets deck wording, not passkey wording", () => {
  const p = parsePushPayload(JSON.stringify({ url: "/?deck=abc123" }), ORIGIN, NOW);
  assert.equal(p.title, "deck card waiting");
  assert.match(p.body, /first answer wins/);
  assert.doesNotMatch(p.body, /passkey/);
});

test("expired deck doorbell keeps relay summary (veto lapse auto-approves)", () => {
  const p = parsePushPayload(JSON.stringify({
    title: "deck card waiting",
    body: "mcp request: hub-update — veto window 120s",
    url: "/?deck=abc123",
    expires_at: "2026-12-16T07:59:00Z",
  }), ORIGIN, NOW);
  assert.equal(p.expired, true);
  assert.equal(p.title, "deck card waiting");
  assert.doesNotMatch(p.body, /nothing was granted/);
  assert.equal(p.url, "/?deck=abc123"); // tap lands on the card's truth
});

test("sw.js notificationclick opens the payload approve url, not pwa root", () => {
  // regression (owed fix): the tap target is the approve url from
  // the push payload data (?request=/?deck= deep link), opened via
  // clients.openWindow with the absolute url -- never a bare "/"
  // pwa-root navigation that drops the deep link.
  const sw = readFileSync(new URL("../sw.js", import.meta.url), "utf8");
  assert.match(sw, /addEventListener\("notificationclick"/);
  assert.match(sw, /event\.notification\.data && event\.notification\.data\.url/);
  assert.match(sw, /clients\.openWindow\(absolute\)/);
  assert.doesNotMatch(sw, /openWindow\(["']\/["']\)/);
  assert.doesNotMatch(sw, /\.navigate\(/);
  // and the url stored on the notification is the payload's url
  assert.match(sw, /data: \{ url: p\.url/);
});
