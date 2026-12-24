// proposal queue + cap override (oz ruling dec 23 2026): queue
// state normalization (tolerant of aliases and of absence — old
// agent), blocked-reason derivation, the expandable queue view
// wording, and the deliberate override process controls.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  normalizeQueueState, queueSectionHtml, queueUnavailableHtml,
  buildCapOverride, CAP_OVERRIDE_DURATIONS, isQueuedProposal,
} from "../assets/queue.js";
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
  assert.match(html, /<details class="expandable queue-section">/);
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
  // max_live_ssh choices are exactly 2..4
  for (const n of [2, 3, 4]) {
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
    { ...base, max_live_ssh: 5 },
    { ...base, max_live_ssh: 2.5 },
    { ...base, expires_at: "2026-12-24T03:36:01Z" }, // >4h
    { ...base, expires_at: base.issued_at },
    { ...base, action: "ssh" },
    { ...base, admit_request_id: "" },
  ]) {
    assert.ok(validateCapOverrideFields(bad, "n").length, JSON.stringify(bad));
  }
  assert.ok(validateCapOverrideFields(base, "other-node").length);
  // exactly 4h and max 4 are allowed
  const maxed = buildCapOverride({
    admitRequestId: "ssh-q1", nodeId: "n", maxLiveSsh: 4,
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
