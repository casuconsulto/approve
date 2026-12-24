// error-text mapping (phase 2b.1 slice C): gone (404) vs relay error
// vs unreachable vs passkey ceremony must stay distinct sentences with
// distinct next moves. the old opaque "relay refused the answer" must
// never come back.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  RelayRefusal, relayErrorHtml, ceremonyErrorHtml, normalizeNotifyCode,
} from "../assets/errors.js";

const KINDS = [
  "proposal-load", "proposal-answer", "enrollment-load",
  "enrollment-answer", "enrollment-lookup", "revocation",
  "notify-vapid", "notify-subscribe", "queue-load", "cap-override",
];

test("no kind/status combination produces the old opaque text", () => {
  for (const kind of KINDS) {
    for (const status of [0, 400, 404, 410, 500, 502]) {
      const html = relayErrorHtml(kind, status);
      assert.ok(!html.includes("relay refused"), `${kind} ${status}: ${html}`);
      assert.ok(html.length > 40, `${kind} ${status} too terse`);
    }
  }
});

test("proposal 404: expired / relay restarted / already answered, re-ask tacitus", () => {
  for (const kind of ["proposal-load", "proposal-answer"]) {
    const html = relayErrorHtml(kind, 404);
    assert.match(html, /expired/);
    assert.match(html, /relay restarted/);
    assert.match(html, /already answered/);
    assert.match(html, /re-ask tacitus in chat for a fresh proposal/);
  }
  // answering a gone proposal must say the signature went nowhere
  assert.match(relayErrorHtml("proposal-answer", 404), /nothing was granted/);
});

test("proposal non-404 relay error is not worded as expiry", () => {
  const html = relayErrorHtml("proposal-answer", 502);
  assert.match(html, /http 502/);
  assert.match(html, /isn't expiry/);
  assert.match(html, /not stored/);
  assert.ok(!html.includes("re-ask tacitus"));
});

test("network failure (status 0) is its own sentence", () => {
  for (const kind of KINDS) {
    assert.match(relayErrorHtml(kind, 0), /couldn't reach the relay/, kind);
  }
});

test("enrollment 404s: fresh ceremony in the cli, per stage", () => {
  assert.match(relayErrorHtml("enrollment-load", 404), /local-agent approve enroll/);
  assert.match(relayErrorHtml("enrollment-load", 404), /already answered/);
  const answer = relayErrorHtml("enrollment-answer", 404);
  assert.match(answer, /passkey created, but the ceremony is gone/);
  assert.match(answer, /cannot approve anything/);
  const lookup = relayErrorHtml("enrollment-lookup", 404);
  assert.match(lookup, /mistyped/);
  assert.match(lookup, /expired/);
});

test("notify: vapid 404 degrades to not-available-yet, subscribe 404 blames the code", () => {
  const vapid = relayErrorHtml("notify-vapid", 404);
  assert.match(vapid, /notifications not available yet/);
  assert.match(vapid, /approving proposals is unaffected/);
  const sub = relayErrorHtml("notify-subscribe", 404);
  assert.match(sub, /invalid or expired/);
  assert.match(sub, /local-agent approve notify-code/);
  assert.ok(!sub.includes("not available yet"));
});

test("revocation failures say grants are still live", () => {
  for (const status of [0, 404, 500]) {
    assert.match(relayErrorHtml("revocation", status), /still live/, String(status));
  }
});

test("ceremony errors are phone-side, never relay/expiry", () => {
  const cancelled = ceremonyErrorHtml(
    Object.assign(new Error("x"), { name: "NotAllowedError" }));
  assert.match(cancelled, /cancelled or timed out/);
  assert.match(cancelled, /nothing reached the relay/);
  // empty prompt on the phone names the desktop platform-bound
  // trap and the one-phone-enrollment fix
  assert.match(cancelled, /desktop platform-bound/);
  assert.match(cancelled, /cannot detect it/);
  assert.match(cancelled, /one enrollment on the phone/);

  const generic = ceremonyErrorHtml(
    Object.assign(new Error("<script>"), { name: "WeirdError" }));
  assert.match(generic, /passkey ceremony failed/);
  assert.match(generic, /not expiry/);
  assert.ok(!generic.includes("<script>"), "message must be escaped");

  for (const name of ["InvalidStateError", "SecurityError", "NotSupportedError"]) {
    const html = ceremonyErrorHtml(Object.assign(new Error("x"), { name }));
    assert.match(html, /nothing was signed/, name);
  }
});

test("RelayRefusal passes through ceremonyErrorHtml untouched", () => {
  const html = relayErrorHtml("proposal-answer", 404);
  assert.equal(ceremonyErrorHtml(new RelayRefusal(html)), html);
});

test("notify code normalization matches enrollment code normalization", () => {
  assert.equal(normalizeNotifyCode(" ABCDE-FGHJK "), "abcdefghjk");
  assert.equal(normalizeNotifyCode("abcde fghjk"), "abcdefghjk");
  assert.equal(normalizeNotifyCode(""), "");
});

test("update proposals get the same families, worded as updates", () => {
  for (const kind of ["update-load", "update-answer"]) {
    for (const status of [0, 400, 404, 500]) {
      const html = relayErrorHtml(kind, status);
      assert.ok(!html.includes("relay refused"), `${kind} ${status}`);
      assert.ok(!html.includes("nothing was granted"), `${kind} ${status}: ${html}`);
    }
    assert.match(relayErrorHtml(kind, 0), /couldn't reach the relay/);
  }
  assert.match(relayErrorHtml("update-load", 404), /expired/);
  assert.match(relayErrorHtml("update-load", 404), /relay restarted/);
  assert.match(relayErrorHtml("update-answer", 404), /nothing was updated/);
  assert.match(relayErrorHtml("update-answer", 502), /isn't expiry/);
});

test("queue/cap-override 404s: older relay, cap unchanged, nothing admitted", () => {
  assert.match(relayErrorHtml("queue-load", 404), /older/);
  assert.match(relayErrorHtml("queue-load", 404), /nothing to override/);
  const o = relayErrorHtml("cap-override", 404);
  assert.match(o, /no cap-override mailbox/);
  assert.match(o, /nothing was admitted/);
  assert.match(o, /cap is unchanged/);
  assert.match(relayErrorHtml("cap-override", 0), /cap is unchanged/);
  assert.match(relayErrorHtml("cap-override", 502), /http 502/);
});
