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
