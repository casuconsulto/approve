// approval history explorer pure logic + expandable pattern
// (oz dec 18 2026): merge-latest over the append-only ledger,
// pending derivation, signable deep links, filters, and the
// read-only guarantee (no answer/edit controls in history).
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  mergeLatest, isPending, isPastExpiry, pendingLink,
  historyQuery, filterEntries, fmtWhen, resolutionLabel,
  historyEntryHtml, HISTORY_KINDS, HISTORY_RESOLUTIONS,
} from "../assets/history.js";
import { expandableHtml } from "../assets/ui-patterns.js";

const esc = (s) => String(s).replace(/[&<>\"']/g,
  (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;",
    '"': "&quot;", "'": "&#39;" }[c]));
const NOW = Date.parse("2026-12-18T21:13:00Z");
const inSecs = (s) => new Date(NOW + s * 1000).toISOString();

const entry = (over = {}) => ({
  seq: 1, id: "req-1", kind: "exec", class: "local-agent.exec",
  title: "exec proposal", scope_summary: "run git status",
  origin: "local-agent", requested_at: inSecs(-600),
  resolved_at: null, resolution: "pending", answered_via: null,
  expires_at: inSecs(300), ...over,
});

test("mergeLatest: highest seq per id wins, newest first", () => {
  const merged = mergeLatest([
    entry({ seq: 3, id: "a", resolution: "approved",
      resolved_at: inSecs(-60), answered_via: "phone" }),
    entry({ seq: 1, id: "a" }),
    entry({ seq: 2, id: "b", kind: "approval" }),
    entry({ seq: 4, id: "c", kind: "grant" }),
    null, { seq: 9 }, entry({ seq: 5, id: "" }),
  ]);
  assert.deepEqual(merged.map((e) => e.id), ["c", "a", "b"]);
  assert.equal(merged[1].resolution, "approved");
  assert.deepEqual(mergeLatest(null), []);
  assert.deepEqual(mergeLatest("nope"), []);
});

test("pending is latest-event state, not the proposed event", () => {
  // server resolution=pending would return seq 1 too; the
  // merged view must not call this pending anymore.
  const merged = mergeLatest([
    entry({ seq: 1 }),
    entry({ seq: 2, resolution: "denied",
      resolved_at: inSecs(-30), answered_via: "phone" }),
  ]);
  assert.equal(merged.length, 1);
  assert.equal(isPending(merged[0]), false);
  assert.equal(pendingLink(merged[0], NOW), null);
});

test("pendingLink: proposals sign, cards answer, rest null", () => {
  for (const kind of ["grant", "update", "exec", "ssh"]) {
    assert.deepEqual(pendingLink(entry({ kind }), NOW), {
      href: "/?request=req-1",
      label: "open proposal — sign with passkey",
    });
  }
  for (const kind of ["approval", "dialogue"]) {
    assert.equal(pendingLink(entry({ kind }), NOW).href,
      "/?deck=req-1");
  }
  assert.equal(pendingLink(entry({ kind: "mystery" }), NOW), null);
  // past expiry: no link, honestly labeled
  const stale = entry({ expires_at: inSecs(-1) });
  assert.equal(isPastExpiry(stale, NOW), true);
  assert.equal(pendingLink(stale, NOW), null);
  assert.equal(resolutionLabel(stale, NOW),
    "pending · past expiry");
  // id is url-encoded, never raw
  assert.equal(
    pendingLink(entry({ id: "a/b?c=d" }), NOW).href,
    "/?request=a%2Fb%3Fc%3Dd");
});

test("historyQuery: limit always, before/kind when set", () => {
  assert.equal(historyQuery(), "/history?limit=100");
  assert.equal(historyQuery({ before: 42, kind: "exec" }),
    "/history?limit=100&before=42&kind=exec");
  assert.equal(historyQuery({ limit: 5 }), "/history?limit=5");
});

test("filterEntries: resolution is current state, search spans fields", () => {
  const entries = [
    entry({ id: "a", resolution: "approved" }),
    entry({ id: "b", kind: "approval", class: "hub.lifecycle",
      title: "hub update", scope_summary: "reload the hub",
      resolution: "pending" }),
    entry({ id: "c", kind: "grant", title: "write grant",
      scope_summary: "write ~/notes", resolution: "denied",
      answered_via: "desktop" }),
  ];
  assert.deepEqual(
    filterEntries(entries, { resolution: "pending" })
      .map((e) => e.id), ["b"]);
  assert.deepEqual(
    filterEntries(entries, { query: "hub reload" })
      .map((e) => e.id), ["b"]);
  assert.deepEqual(
    filterEntries(entries, { query: "DESKTOP" })
      .map((e) => e.id), ["c"]);
  assert.deepEqual(
    filterEntries(entries, { resolution: "denied", query: "hub" }),
    []);
  assert.equal(filterEntries(entries).length, 3);
});

test("fmtWhen: relative + absolute, garbage is empty", () => {
  assert.match(fmtWhen(inSecs(-10), NOW), /^just now · /);
  assert.match(fmtWhen(inSecs(-600), NOW), /^10m ago · /);
  assert.match(fmtWhen(inSecs(3600), NOW), /^in 1h · /);
  assert.equal(fmtWhen("not a date", NOW), "");
  assert.equal(fmtWhen(null, NOW), "");
});

test("historyEntryHtml: past is collapsed + read-only, pending links out", () => {
  const past = historyEntryHtml(entry({
    resolution: "approved", resolved_at: inSecs(-60),
    answered_via: "phone",
  }), esc, NOW);
  assert.match(past, /^<details class="deck-item history-entry">/);
  assert.match(past, /<summary class="history-summary">/);
  assert.match(past, /approved/);
  assert.match(past, /via phone/);
  // read-only: no buttons, no inputs, no answer controls
  assert.doesNotMatch(past, /<button|<input|<textarea|<select/);
  assert.doesNotMatch(past, /history-open/);

  const pending = historyEntryHtml(entry(), esc, NOW);
  assert.match(pending, /history-entry pending/);
  assert.match(pending,
    /<a class="history-open" href="\/\?request=req-1">/);
  assert.doesNotMatch(pending, /<button|<input|<textarea/);
});

test("historyEntryHtml escapes ledger text", () => {
  const html = historyEntryHtml(entry({
    title: "<script>alert(1)</script>",
    scope_summary: '"><img src=x onerror=alert(1)>',
  }), esc, NOW);
  assert.doesNotMatch(html, /<script>|<img/);
  assert.match(html, /&lt;script&gt;/);
});

test("vocabulary matches the ledger contract", () => {
  assert.deepEqual(HISTORY_RESOLUTIONS,
    ["pending", "approved", "denied", "expired", "refused"]);
  assert.ok(HISTORY_KINDS.includes("ssh"));
});

test("expandableHtml: heading is the summary, collapsed by default", () => {
  const html = expandableHtml({
    heading: "card bus settings", bodyHtml: "<p>items</p>", esc,
  });
  assert.match(html, /^<details class="expandable">/);
  assert.match(html,
    /<summary class="expandable-heading">\s*<h3 class="deck-heading">card bus settings<\/h3>/);
  assert.match(html, /<div class="expandable-body"><p>items<\/p><\/div>/);
  assert.doesNotMatch(html, /<details[^>]* open/);
  const open = expandableHtml({
    heading: "x <y>", bodyHtml: "", esc, open: true,
  });
  assert.match(open, /<details class="expandable" open>/);
  assert.match(open, /x &lt;y&gt;/);
});
