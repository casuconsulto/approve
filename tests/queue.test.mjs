// proposal queue + cap override (oz ruling dec 23 2026): queue
// state normalization (tolerant of aliases and of absence — old
// agent), blocked-reason derivation, the expandable queue view
// wording, and the deliberate override process controls.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  normalizeQueueState, queueSectionHtml, queueUnavailableHtml,
  buildCapOverride, CAP_OVERRIDE_DURATIONS, isQueuedProposal,
  isBlockedOnCapEntry, blockedOnCapHead, hasBlockedOnCap,
} from "../assets/queue.js";
import { readFileSync } from "node:fs";
import {
  canonicalCapOverrideBytes, validateCapOverrideFields,
} from "../assets/canonical.js";

const PAYLOAD = {
  node_id: "flyusa-32",
  queue: {
    max_live_ssh: 1,
    live_ssh_grants: [{
      id: "ssh-live-1", purpose: "debug the deck <now>",
      fingerprint: "SHA256:abc123", expires_at: "2026-12-24T00:00:00Z",
      user: "oz",
    }],
    signable: null,
    queued: [
      { request_id: "ssh-q1", kind: "ssh", purpose: "second shell",
        position: 1, status: "blocked_on_cap",
        fingerprint: "SHA256:def456" },
      { request_id: "grant-q2", kind: "grant", purpose: "write files",
        position: 2 },
      { request_id: "ssh-q3", kind: "ssh", purpose: "third shell",
        position: 3, blocked_reason: "waiting on oz" },
    ],
  },
};

test("old agent payload without queue fields normalizes to null", () => {
  assert.equal(normalizeQueueState({ node_id: "n", kind: "ssh" }), null);
  assert.equal(normalizeQueueState(null), null);
  assert.equal(normalizeQueueState("queue"), null);
  assert.equal(normalizeQueueState({}), null);
});

test("queue state: live grants, queued positions, blocked reasons", () => {
  const s = normalizeQueueState(PAYLOAD);
  assert.equal(s.nodeId, "flyusa-32");
  assert.equal(s.maxLiveSsh, 1);
  assert.equal(s.liveSshGrants[0].purpose, "debug the deck <now>");
  assert.equal(s.liveSshGrants[0].fingerprint, "SHA256:abc123");
  assert.equal(s.signable, null);
  assert.deepEqual(s.queued.map((e) => e.id),
    ["ssh-q1", "grant-q2", "ssh-q3"]);
  assert.match(s.queued[0].blockedReason, /blocked on the ssh cap/);
  assert.match(s.queued[1].blockedReason, /waiting fifo behind #1/);
  // explicit agent reason wins verbatim
  assert.equal(s.queued[2].blockedReason, "waiting on oz");
});

test("aliases: top-level fields, reason, signable proposal", () => {
  const s = normalizeQueueState({
    node_id: "n1",
    live_ssh_grants: [{ grant_id: "g1", reason: "r",
      key_fingerprint: "SHA256:x", expiry: "2026-12-24T01:00:00Z" }],
    signable_proposal: { id: "req-1", kind: "grant", reason: "sign me" },
    queued_proposals: [{ id: "req-2", kind: "ssh", reason: "later" }],
  });
  assert.equal(s.liveSshGrants[0].id, "g1");
  assert.equal(s.liveSshGrants[0].purpose, "r");
  assert.equal(s.signable.id, "req-1");
  assert.equal(s.queued[0].position, 1);
  assert.match(s.queued[0].blockedReason,
    /waiting fifo behind the signable proposal/);
});

test("head ssh blocked on cap derives even without a status", () => {
  const s = normalizeQueueState({ node_id: "n", queue: {
    live_ssh_grants: [{ id: "g", purpose: "p" }],
    queued: [{ request_id: "s1", kind: "ssh", purpose: "q" }],
  } });
  assert.match(s.queued[0].blockedReason, /blocked on the ssh cap/);
});

test("empty queue object still normalizes (honest empty view)", () => {
  const s = normalizeQueueState({ node_id: "n", queue: {} });
  assert.deepEqual(s.liveSshGrants, []);
  assert.deepEqual(s.queued, []);
  assert.equal(s.maxLiveSsh, 1);
  const html = queueSectionHtml(s);
  assert.match(html, /no live ssh grants/);
  assert.match(html, /queue is empty/);
  assert.match(html, /nothing to override/);
  assert.ok(!html.includes("queue-override-btn"));
});

test("queue view: expandable, live purpose/fingerprint/expiry, signable, positions", () => {
  const s = normalizeQueueState({
    ...PAYLOAD,
    queue: { ...PAYLOAD.queue,
      signable: { request_id: "req-sign", kind: "grant",
        purpose: "the signable one" } },
  });
  const html = queueSectionHtml(s, { fmtTime: (r) => `T(${r})` });
  // blocked-on-cap head (ssh-q1) opens the section (oz dec 24)
  assert.match(html, /<details class="expandable queue-section" open>/);
  assert.match(html, /proposal queue — 1 live ssh · 1 signable · 3 queued/);
  // live grant purpose escaped, fingerprint + expiry shown
  assert.ok(html.includes("debug the deck &lt;now&gt;"));
  assert.ok(!html.includes("debug the deck <now>"));
  assert.ok(html.includes("SHA256:abc123"));
  assert.ok(html.includes("T(2026-12-24T00:00:00Z)"));
  assert.ok(html.includes("the signable one"));
  assert.ok(html.includes("#1 · blocked on the ssh cap"));
  assert.ok(html.includes(
    "#2 · waiting fifo behind the signable proposal"));
});

test("override process: select one queued ssh, warning, caps, admission copy", () => {
  const html = queueSectionHtml(normalizeQueueState(PAYLOAD));
  // only queued ssh proposals are selectable, one radio each
  const radios = html.match(/name="queue-admit"/g) || [];
  assert.equal(radios.length, 2);
  assert.ok(html.includes('value="ssh-q1"'));
  assert.ok(html.includes('value="ssh-q3"'));
  assert.ok(!html.includes('value="grant-q2"'));
  // explicit concurrent-full-shells warning
  assert.match(html, /concurrent full shells/);
  assert.match(html, /full user shell with no command parsing/);
  // admission is not approval, plainly, more than once
  assert.match(html, /admission is not approval/);
  assert.match(html, /still needs its own passkey signature/);
  assert.match(html, /grants no shell by itself/);
  // max_live_ssh choices: sparse set up to unrealistically high 256
  for (const n of [2, 3, 4, 8, 16, 64, 256]) {
    assert.ok(html.includes(`<option value="${n}"`), `max ${n}`);
  }
  assert.ok(!html.includes('<option value="1"'));
  assert.ok(!html.includes('<option value="5"'));
  // durations all within 4h
  for (const d of CAP_OVERRIDE_DURATIONS) {
    assert.ok(d.seconds <= 14400, d.label);
    assert.ok(html.includes(`<option value="${d.seconds}"`), d.label);
  }
  // deliberate: understanding checkbox + disabled sign button
  assert.ok(html.includes('id="queue-understand"'));
  assert.match(html, /id="queue-override-btn" class="danger" disabled/);
  assert.match(html, /local-agent approver passkey \(not\s+the approve login passkey\)/);
});

test("unavailable view names the old-agent case, offers no signing", () => {
  const html = queueUnavailableHtml("http 404");
  assert.match(html, /no queue state available \(http 404\)/);
  assert.match(html, /older agent does not publish/);
  assert.ok(!html.includes("queue-override-btn"));
});

test("buildCapOverride: exact signed shape, alphabetical canonical bytes", () => {
  const o = buildCapOverride({
    admitRequestId: "ssh-q1", nodeId: "flyusa-32", maxLiveSsh: 2,
    durationSeconds: 3600, id: "override-1",
    now: new Date("2026-12-23T23:36:00Z"),
  });
  assert.deepEqual(o, {
    action: "cap_override", admit_request_id: "ssh-q1",
    expires_at: "2026-12-24T00:36:00Z", id: "override-1",
    issued_at: "2026-12-23T23:36:00Z", max_live_ssh: 2,
    node_id: "flyusa-32",
  });
  assert.equal(canonicalCapOverrideBytes(o),
    '{"action":"cap_override","admit_request_id":"ssh-q1",' +
    '"expires_at":"2026-12-24T00:36:00Z","id":"override-1",' +
    '"issued_at":"2026-12-23T23:36:00Z","max_live_ssh":2,' +
    '"node_id":"flyusa-32"}');
  assert.deepEqual(validateCapOverrideFields(o, "flyusa-32"), []);
});

test("validateCapOverrideFields refuses out-of-cap overrides", () => {
  const base = buildCapOverride({
    admitRequestId: "ssh-q1", nodeId: "n", maxLiveSsh: 2,
    durationSeconds: 3600, id: "o1",
    now: new Date("2026-12-23T23:36:00Z"),
  });
  for (const bad of [
    { ...base, max_live_ssh: 1 },
    { ...base, max_live_ssh: 257 },
    { ...base, max_live_ssh: 2.5 },
    { ...base, expires_at: "2026-12-24T03:36:01Z" }, // >4h
    { ...base, expires_at: base.issued_at },
    { ...base, action: "ssh" },
    { ...base, admit_request_id: "" },
  ]) {
    assert.ok(validateCapOverrideFields(bad, "n").length, JSON.stringify(bad));
  }
  assert.ok(validateCapOverrideFields(base, "other-node").length);
  // exactly 4h and max 256 are allowed
  const maxed = buildCapOverride({
    admitRequestId: "ssh-q1", nodeId: "n", maxLiveSsh: 256,
    durationSeconds: 14400, id: "o2",
    now: new Date("2026-12-23T23:36:00Z"),
  });
  assert.deepEqual(validateCapOverrideFields(maxed, "n"), []);
});

test("blocked-on-cap payload without canonical bytes is queued, not signable", () => {
  // exact shape relay served dec 24 req-20261224-063459-dacac3c2179d
  assert.equal(isQueuedProposal({
    kind: "ssh", status: "blocked", queue_state: "blocked-on-cap",
    signable: false, blocked_reason: "blocked-on-cap", position: 1,
  }), true);
  assert.equal(isQueuedProposal({ status: "queued" }), true);
  assert.equal(isQueuedProposal({
    status: "pending", signable: true, canonical_bytes: "{}",
  }), false);
  assert.equal(isQueuedProposal({ canonical_bytes: "{}" }), false);
  assert.equal(isQueuedProposal(null), false);
});

test("blocked_by names the blocker in queue view + banner (oz dec 24)", async () => {
  const { queuedProposalText, blockedByText, normalizeBlockedBy } =
    await import("../assets/queue.js");
  const blocker = { request_id: "req-live-1", kind: "ssh",
    purpose: "pentest session", expires_at: "2026-12-24T02:00:00Z" };
  const s = normalizeQueueState({ node_id: "n", queue: {
    max_live_ssh: 1, live_ssh_grants: [], signable: null,
    queued: [
      { request_id: "ssh-q1", kind: "ssh", purpose: "next shell",
        position: 1, queue_state: "blocked-on-cap",
        blocked_reason: "blocked-on-cap", blocked_by: blocker },
      { request_id: "ssh-q2", kind: "ssh", purpose: "later shell",
        position: 2, queue_state: "queued",
        blocked_reason: "queued-ahead",
        blocked_by: { request_id: "ssh-q1", kind: "ssh",
          purpose: "next shell",
          expires_at: "2026-12-24T05:00:00Z" } },
      { request_id: "ssh-q3", kind: "ssh", purpose: "cap shell",
        position: 3, blocked_reason: "ssh cap full",
        blocked_by: blocker },
    ],
  } });
  assert.deepEqual(s.queued[0].blockedBy, {
    id: "req-live-1", kind: "ssh", purpose: "pentest session",
    expiresAt: "2026-12-24T02:00:00Z" });
  // generic token reason yields to the naming; meaningful reason
  // rides in front of it
  assert.equal(s.queued[0].blockedReason,
    "blocked by ssh pentest session (req-live-1) "
    + "until 2026-12-24T02:00:00Z");
  assert.equal(s.queued[1].blockedReason,
    "blocked by ssh next shell (ssh-q1) until 2026-12-24T05:00:00Z");
  assert.equal(s.queued[2].blockedReason,
    "ssh cap full — blocked by ssh pentest session (req-live-1) "
    + "until 2026-12-24T02:00:00Z");
  const html = queueSectionHtml(s, { fmtTime: (r) => `T(${r})` });
  assert.ok(html.includes("#1 · blocked by ssh pentest session "
    + "(req-live-1) until T(2026-12-24T02:00:00Z)"));
  // proposal banner: state + position + named blocker, from
  // top-level fields or the embedded queue entry
  assert.equal(queuedProposalText({
    request_id: "ssh-q1", queue_state: "blocked-on-cap",
    queue_position: 1, blocked_reason: "blocked-on-cap",
    blocked_by: blocker,
  }, (r) => `T(${r})`),
  "blocked-on-cap at position 1 — blocked by ssh pentest session "
  + "(req-live-1) until T(2026-12-24T02:00:00Z)");
  assert.equal(queuedProposalText({
    request_id: "ssh-q1", status: "blocked",
    queue: { queued: [{ request_id: "ssh-q1", position: 1,
      queue_state: "blocked-on-cap", blocked_by: blocker }] },
  }),
  "blocked at position 1 — blocked by ssh pentest session "
  + "(req-live-1) until 2026-12-24T02:00:00Z");
  assert.equal(normalizeBlockedBy(null), null);
  assert.equal(normalizeBlockedBy({}), null);
  assert.equal(blockedByText(null), "");
});

test("blocked_reason token at position 1, no status: blocked state derives (oz dec 24)", () => {
  // exact defect shape: blocked-on-cap ssh exists, no status on
  // the entry, live list empty (holder unlisted/cooldown), and
  // oz was told there was nothing to sign.
  const s = normalizeQueueState({ node_id: "n", queue: {
    max_live_ssh: 1, live_ssh_grants: [], signable: null,
    queued: [
      { request_id: "ssh-q1", kind: "ssh", purpose: "next shell",
        position: 1, blocked_reason: "blocked-on-cap" },
      { request_id: "ssh-q2", kind: "ssh", purpose: "later shell",
        position: 2, blocked_reason: "queued-ahead" },
    ],
  } });
  assert.equal(s.queued[0].status, "");
  assert.equal(s.queued[0].blockedReason, "blocked on the ssh cap");
  assert.equal(isBlockedOnCapEntry(s.queued[0], s), true);
  assert.equal(isBlockedOnCapEntry(s.queued[1], s), false);
  assert.equal(blockedOnCapHead(s).id, "ssh-q1");
  assert.equal(hasBlockedOnCap(s), true);
  const html = queueSectionHtml(s);
  assert.ok(html.includes("#1 · blocked on the ssh cap"));
  // section opens and the head is preselected for the override
  assert.match(html, /<details class="expandable queue-section" open>/);
  assert.ok(html.includes(
    '<input type="radio" name="queue-admit" value="ssh-q1" checked>'));
  assert.ok(html.includes(
    '<input type="radio" name="queue-admit" value="ssh-q2">'));
  assert.match(html, /ssh-q1<\/span>\s+is preselected above/);
  // preselection is not consent: understand unticked, sign disabled
  assert.ok(html.includes('<input type="checkbox" id="queue-understand">'));
  assert.ok(!html.includes('id="queue-understand" checked'));
  assert.match(html, /id="queue-override-btn" class="danger" disabled/);
});

test("override preselects only the blocked-on-cap head, not other queued ssh", () => {
  const html = queueSectionHtml(normalizeQueueState(PAYLOAD));
  assert.ok(html.includes('value="ssh-q1" checked'));
  assert.ok(!html.includes('value="ssh-q3" checked'));
  assert.equal((html.match(/name="queue-admit"[^>]*checked/g) || []).length, 1);
  assert.ok(!html.includes('id="queue-understand" checked'));
  assert.match(html, /id="queue-override-btn" class="danger" disabled/);
});

test("no blocked-on-cap head: section stays closed, nothing preselected", () => {
  const s = normalizeQueueState({ node_id: "n", queue: {
    max_live_ssh: 1, live_ssh_grants: [],
    signable: { request_id: "req-sign", kind: "grant",
      purpose: "the signable one" },
    queued: [{ request_id: "ssh-q1", kind: "ssh",
      purpose: "later shell", position: 1,
      blocked_reason: "queued-ahead" }],
  } });
  assert.equal(hasBlockedOnCap(s), false);
  assert.equal(blockedOnCapHead(s), null);
  const html = queueSectionHtml(s);
  assert.match(html, /<details class="expandable queue-section">/);
  assert.ok(!html.includes("checked>"));
  assert.match(html, /pick a queued ssh/);
});

test("app.js: queued proposal sets approver descriptors before queue render (oz dec 24)", () => {
  const app = readFileSync(
    new URL("../assets/app.js", import.meta.url), "utf8");
  const queued = app.slice(app.indexOf("if (isQueuedProposal(body))"),
    app.indexOf("renderQueueSection(body, true)"));
  assert.match(queued,
    /proposalApproverDescriptors =\s+approverCredentialDescriptors\(body, b64urlDecode\)/);
});

test("app.js: queue home auto-loads saved/param node, opens on blocked-on-cap (oz dec 24)", () => {
  const app = readFileSync(
    new URL("../assets/app.js", import.meta.url), "utf8");
  const home = app.slice(app.indexOf("function initQueueHome"),
    app.indexOf("// --- home: enroll by code"));
  // auto-load is not gated on the ?queue param / manual click
  assert.match(home, /if \(nodeInput\.value\) load\(\);/);
  assert.ok(!home.includes("if (open && nodeInput.value) load();"));
  // blocked-on-cap head opens the outer home section
  assert.match(home, /if \(hasBlockedOnCap\(state\)\) \{/);
  assert.match(home, /outer\.open = true;/);
});

test("multiple signable: list, compat first, links, blocked, identity (oz dec 30)", () => {
  const s = normalizeQueueState({ node_id: "n", queue: {
    max_live_ssh: 64, max_signable: 64, live_ssh_grants: [],
    signable: { request_id: "req-1", kind: "ssh", purpose: "first" },
    signables: [
      { request_id: "req-1", kind: "ssh", purpose: "first shell",
        expires_at: "2026-12-31T00:00:00Z",
        identity: { ask_count: 3,
          last_asked_at: "2026-12-30T20:00:00Z",
          dedupe_key: "abc123",
          consequence: { yes: "authorizes one ephemeral ssh key",
            line: "yes: authorizes one ephemeral ssh key. no: nothing." } } },
      { request_id: "req-2", kind: "exec", purpose: "run tests" },
      { request_id: "req-2", kind: "exec", purpose: "dupe drops" },
      { kind: "grant", purpose: "no id drops" },
      { request_id: "req-3", kind: "grant", purpose: "write files" },
    ],
    queued: [
      { request_id: "ssh-q1", kind: "ssh", purpose: "blocked shell",
        position: 1, queue_state: "blocked-on-cap",
        blocked_reason: "blocked-on-cap",
        blocked_by: { request_id: "req-1", kind: "ssh",
          purpose: "first shell" } },
      { request_id: "ssh-q2", kind: "ssh", purpose: "waiting shell",
        position: 2, queue_state: "queued" },
    ],
    cap_override: null,
  } });
  assert.equal(s.maxSignable, 64);
  assert.deepEqual(s.signables.map((e) => e.id),
    ["req-1", "req-2", "req-3"]);
  assert.equal(s.signable.id, "req-1");
  // asked-again + consequence preserved on the entry
  assert.equal(s.signables[0].ask.count, 3);
  assert.equal(s.signables[0].consequence.source, "relay");
  assert.match(s.signables[0].consequence.line, /ephemeral ssh key/);
  // blocked names its blocker; plain queued counts the signables
  assert.match(s.queued[0].blockedReason,
    /blocked by ssh first shell \(req-1\)/);
  assert.equal(s.queued[1].blockedReason,
    "waiting fifo behind 3 signable proposals");
  const html = queueSectionHtml(s, { open: true });
  assert.match(html, /proposal queue — 0 live ssh · 3 signable · 2 queued/);
  assert.match(html, /signable proposals \(3\)/);
  assert.match(html, /signable cap 64/);
  // every signable links to its own signing page; queued do not
  for (const id of ["req-1", "req-2", "req-3"]) {
    assert.ok(html.includes(`href="/?request=${id}"`), id);
  }
  assert.ok(!html.includes('href="/?request=ssh-q1"'));
  assert.ok(!html.includes("dupe drops"));
  // consequence line + asked-again badge render in the list
  assert.ok(html.includes(
    "yes: authorizes one ephemeral ssh key. no: nothing."));
  assert.match(html, /asked again ×3/);
  // blocked entry still listed with its reason
  assert.ok(html.includes("blocked shell"));
  assert.ok(html.includes("#1 · blocked by ssh first shell (req-1)"));
});

test("signables compat: old signable-only, stale single, max_signable bounds", () => {
  // old agent: only signable, no max_signable -> one-entry list, 64
  const old = normalizeQueueState({ node_id: "n", queue: {
    max_live_ssh: 1, live_ssh_grants: [],
    signable: { request_id: "req-old", kind: "grant",
      purpose: "old ask" },
    queued: [], cap_override: null } });
  assert.deepEqual(old.signables.map((e) => e.id), ["req-old"]);
  assert.equal(old.signable.id, "req-old");
  assert.equal(old.maxSignable, 64);
  const oldHtml = queueSectionHtml(old);
  assert.match(oldHtml, /1 signable · 0 queued/);
  assert.ok(oldHtml.includes('href="/?request=req-old"'));
  // list wins over a stale single; empty list means none signable
  const stale = normalizeQueueState({ node_id: "n", queue: {
    signable: { request_id: "req-stale", kind: "ssh" },
    signables: [{ request_id: "req-a", kind: "ssh" }],
    queued: [] } });
  assert.equal(stale.signable.id, "req-a");
  const none = normalizeQueueState({ node_id: "n", queue: {
    signable: { request_id: "req-stale", kind: "ssh" },
    signables: [], queued: [] } });
  assert.deepEqual(none.signables, []);
  assert.equal(none.signable, null);
  assert.match(queueSectionHtml(none), /nothing signable right now/);
  // max_signable validation: 1..256 kept, else default 64
  for (const [raw, want] of [[1, 1], [2, 2], [256, 256],
      [0, 64], [257, 64], [2.5, 64], ["64", 64], [undefined, 64]]) {
    const s = normalizeQueueState({ node_id: "n", queue: {
      max_signable: raw, signables: [], queued: [] } });
    assert.equal(s.maxSignable, want, String(raw));
  }
  // top-level signables carrier (no queue object)
  const top = normalizeQueueState({ node_id: "n",
    signables: [{ request_id: "req-top", kind: "ssh" }],
    max_signable: 4, queued: [] });
  assert.deepEqual(top.signables.map((e) => e.id), ["req-top"]);
  assert.equal(top.maxSignable, 4);
});
