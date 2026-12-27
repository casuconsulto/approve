// consequence line + asked-again badge (approval-card-identity
// spec, dec 26 2026): every proposal kind renders plain-words
// yes/no/expiry/scope above the raw detail. relay-supplied
// consequence {yes,no,expiry,scope} + ask_count render when
// present; old payloads and malformed fields fall back to the
// client-side per-kind template and never throw — this block
// must never be why a signing card fails to render.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  normalizeConsequence, normalizeAskCount, askCountBadgeHtml,
  consequenceHtml, consequenceKind, dedupeKeyOf, coalescedIntoOf,
} from "../assets/consequence.js";
import { sshCardHtml } from "../assets/ssh-card.js";
import { normalizeQueueState, queueSectionHtml } from "../assets/queue.js";

const KINDS = ["grant", "exec", "ssh", "update", "enroll",
  "cap-override"];

// the kind-specific truth each template must state, beyond the
// yes/no/expiry/scope labels every kind carries.
const KIND_PHRASE = {
  grant: /file access listed below/,
  exec: /argv\s+template listed below/,
  ssh: /full user shell/,
  update: /code execution/,
  enroll: /fingerprint is confirmed/,
  "cap-override": /admission\s+is not approval/,
};

for (const kind of KINDS) {
  test(`consequence template: ${kind} old payload renders yes/no/expiry/scope`, () => {
    // old payload: no consequence, no ask_count, no dedupe_key.
    const html = consequenceHtml({ node_id: "flyusa-32" }, kind,
      { nodeId: "flyusa-32" });
    assert.match(html, /class="consequence"/);
    assert.match(html, /what your answer does/);
    for (const label of ["yes", "no", "expiry", "scope"]) {
      assert.match(html, new RegExp(`<strong>${label}:</strong>`),
        `${kind} missing ${label} line`);
    }
    assert.match(html, KIND_PHRASE[kind]);
    assert.doesNotMatch(html, /asked again/);
    assert.equal(
      normalizeConsequence({}, kind).source, "template");
  });
}

test("consequence template: scope words per kind", () => {
  assert.match(normalizeConsequence({}, "grant").scope, /^once —/);
  assert.match(normalizeConsequence({}, "ssh").scope,
    /never a standing key/);
  // standing scope names its revocation path (spec).
  const enroll = normalizeConsequence({}, "enroll");
  assert.match(enroll.scope, /^standing —/);
  assert.match(enroll.scope, /revoke-all/);
  assert.match(enroll.scope, /approvers\.json/);
  assert.match(normalizeConsequence({}, "cap-override").scope,
    /one named queued proposal/);
});

test("consequence: kind aliases fold, unknown kind is generic", () => {
  assert.equal(consequenceKind("cap_override"), "cap-override");
  assert.equal(consequenceKind("enrollment"), "enroll");
  assert.equal(consequenceKind("whatever"), "generic");
  assert.equal(consequenceKind(undefined), "generic");
  const html = consequenceHtml({}, "whatever");
  assert.match(html, /<strong>yes:<\/strong> exactly what is listed below/);
});

test("consequence: relay object renders as given", () => {
  const payload = {
    consequence: {
      yes: "the three profile urls get fetched, read-only",
      no: "nothing is fetched",
      expiry: "the question dies unanswered",
      scope: "once",
    },
    ask_count: 3,
    last_asked_at: "2026-12-26T20:50:00Z",
    dedupe_key: "abc123def456abc123def456",
  };
  const c = normalizeConsequence(payload, "exec");
  assert.equal(c.source, "relay");
  assert.equal(c.yes, "the three profile urls get fetched, read-only");
  // bare scope token expands to plain words.
  assert.match(c.scope, /^once — this one proposal only/);
  const html = consequenceHtml(payload, "exec",
    { fmtTime: (rfc) => `fmt(${rfc})` });
  assert.match(html, /the three profile urls get fetched, read-only/);
  assert.match(html, /asked again ×3 · last asked fmt\(2026-12-26T20:50:00Z\)/);
  // dedupe key shown truncated as the question id.
  assert.match(html, /question <span class="mono">abc123def456abc1…<\/span>/);
});

test("consequence: partial relay object fills gaps from template", () => {
  const c = normalizeConsequence(
    { consequence: { yes: "only this" } }, "grant");
  assert.equal(c.source, "relay");
  assert.equal(c.yes, "only this");
  assert.match(c.no, /15-minute cooldown/);
  assert.match(c.expiry, /doing nothing also denies/);
  assert.match(c.scope, /^once —/);
});

test("consequence: scope tokens and sentences", () => {
  const scopeOf = (scope) =>
    normalizeConsequence({ consequence: { scope } }, "grant").scope;
  assert.match(scopeOf("session"), /^session — until the session ends/);
  assert.match(scopeOf("standing"), /^standing — stays in effect until revoked/);
  assert.match(scopeOf("standing"), /revoke-all/);
  assert.equal(scopeOf("until friday, then it stops"),
    "until friday, then it stops");
});

test("consequence: nested proposal.consequence, top level wins", () => {
  const nested = { proposal: { consequence: { yes: "nested yes" } } };
  assert.equal(normalizeConsequence(nested, "grant").yes, "nested yes");
  const both = {
    consequence: { yes: "top yes" },
    proposal: { consequence: { yes: "nested yes" } },
  };
  assert.equal(normalizeConsequence(both, "grant").yes, "top yes");
});

// the relay slice's exact nested shape (dec 26 2026): identity
// carries dedupe/ask/coalesced + consequence, nothing top-level.
const IDENTITY_PAYLOAD = {
  identity: {
    dedupe_key: "abc123def456abc123def456",
    ask_count: 3,
    last_asked_at: "2026-12-26T20:50:00Z",
    coalesced_into: null,
    consequence: {
      yes: "the three profile urls get fetched, read-only",
      no: "nothing is fetched",
      expiry: "the question dies unanswered",
      scope: "once",
      line: "yes fetches the three profile urls read-only; "
        + "no or expiry fetches nothing.",
    },
  },
};

test("consequence: nested identity shape renders relay words + badge", () => {
  const c = normalizeConsequence(IDENTITY_PAYLOAD, "exec");
  assert.equal(c.source, "relay");
  assert.equal(c.yes, "the three profile urls get fetched, read-only");
  assert.equal(c.no, "nothing is fetched");
  assert.equal(c.expiry, "the question dies unanswered");
  assert.match(c.scope, /^once — this one proposal only/);
  assert.equal(c.line,
    "yes fetches the three profile urls read-only; "
    + "no or expiry fetches nothing.");
  assert.deepEqual(normalizeAskCount(IDENTITY_PAYLOAD), {
    count: 3,
    lastAskedAt: "2026-12-26T20:50:00Z",
    dedupeKey: "abc123def456abc123def456",
    coalescedInto: "",
  });
  assert.equal(dedupeKeyOf(IDENTITY_PAYLOAD),
    "abc123def456abc123def456");
  assert.equal(coalescedIntoOf(IDENTITY_PAYLOAD), "");
  const html = consequenceHtml(IDENTITY_PAYLOAD, "exec",
    { fmtTime: (rfc) => `fmt(${rfc})` });
  assert.match(html, /class="consequence-line">yes fetches the three/);
  assert.match(html, /the three profile urls get fetched, read-only/);
  assert.match(html, /asked again ×3 · last asked fmt\(2026-12-26T20:50:00Z\)/);
  assert.match(html, /question <span class="mono">abc123def456abc1…<\/span>/);
  assert.doesNotMatch(html, /coalesced into/);
});

test("consequence: identity wins per-field, older shapes fill gaps", () => {
  const payload = {
    identity: {
      ask_count: 4,
      dedupe_key: "identity-key",
      consequence: { yes: "identity yes" },
    },
    consequence: { yes: "top yes", no: "top no" },
    ask_count: 9,
    last_asked_at: "2026-12-26T20:50:00Z",
    dedupe_key: "top-key",
    proposal: {
      consequence: { yes: "proposal yes", expiry: "proposal expiry" },
      ask_count: 7,
    },
  };
  const c = normalizeConsequence(payload, "grant");
  assert.equal(c.yes, "identity yes");
  assert.equal(c.no, "top no");
  assert.equal(c.expiry, "proposal expiry");
  assert.match(c.scope, /^once —/); // template fills the rest
  const ask = normalizeAskCount(payload);
  assert.equal(ask.count, 4);
  assert.equal(ask.dedupeKey, "identity-key");
  assert.equal(ask.lastAskedAt, "2026-12-26T20:50:00Z");
  // proposal.identity reads too, below top-level.
  const proposalIdentity = {
    proposal: { identity: { ask_count: 2, dedupe_key: "p-key",
      consequence: { yes: "proposal identity yes" } } },
  };
  assert.equal(normalizeConsequence(proposalIdentity, "grant").yes,
    "proposal identity yes");
  assert.equal(normalizeAskCount(proposalIdentity).count, 2);
  assert.equal(dedupeKeyOf(proposalIdentity), "p-key");
});

test("ask badge: identity count is authoritative, malformed falls through", () => {
  // valid identity count 1 = first ask, stale top-level count
  // does not resurrect a badge.
  assert.equal(normalizeAskCount(
    { identity: { ask_count: 1 }, ask_count: 5 }), null);
  // malformed identity count falls through to the next source.
  assert.equal(normalizeAskCount(
    { identity: { ask_count: "three" }, ask_count: 5 }).count, 5);
  assert.equal(normalizeAskCount(
    { identity: { ask_count: null }, proposal: { ask_count: 2 } }).count, 2);
  // malformed identity object entirely: older shapes still read.
  for (const identity of ["x", 42, [], null]) {
    assert.equal(normalizeAskCount({ identity, ask_count: 2 }).count, 2);
    assert.equal(normalizeConsequence(
      { identity, consequence: { yes: "top yes" } }, "grant").yes,
      "top yes");
  }
  // malformed identity fields fall back per-field, never throw.
  const c = normalizeConsequence({ identity: {
    ask_count: {}, last_asked_at: 42, dedupe_key: [],
    coalesced_into: {}, consequence: { yes: 42, line: [] },
  } }, "grant");
  assert.equal(c.source, "template");
  assert.equal(c.line, "");
});

test("consequence: coalesced_into surfaces in normalize + head row", () => {
  const payload = { identity: {
    dedupe_key: "feedfacefeedface",
    ask_count: 2,
    last_asked_at: "2026-12-26T20:50:00Z",
    coalesced_into: "req-20261226-205000-abcdef",
    consequence: { yes: "identity yes", scope: "once" },
  } };
  assert.equal(coalescedIntoOf(payload), "req-20261226-205000-abcdef");
  assert.equal(normalizeAskCount(payload).coalescedInto,
    "req-20261226-205000-abcdef");
  const html = consequenceHtml(payload, "grant");
  assert.match(html,
    /coalesced into <span class="mono">req-20261226-205000-abcdef<\/span>/);
  // even on a first ask (no badge) the coalesced target shows.
  const firstAsk = consequenceHtml({ identity: {
    ask_count: 1, coalesced_into: "req-primary",
  } }, "grant");
  assert.doesNotMatch(firstAsk, /asked again/);
  assert.match(firstAsk, /coalesced into/);
});

test("consequence: malformed payloads fall back, never throw", () => {
  const malformed = [
    null, undefined, "grant", 42, [],
    { consequence: "yes please" },
    { consequence: ["yes"] },
    { consequence: { yes: 42, no: null, expiry: {}, scope: [] } },
    { consequence: { yes: "   ", no: "" } },
    { proposal: "nope", consequence: null },
  ];
  for (const payload of malformed) {
    const c = normalizeConsequence(payload, "grant");
    assert.equal(c.source, "template", JSON.stringify(payload));
    assert.match(c.yes, /file access listed below/);
    const html = consequenceHtml(payload, "grant");
    assert.match(html, /<strong>yes:<\/strong>/);
  }
});

test("consequence: relay text is escaped, never markup", () => {
  const html = consequenceHtml({
    consequence: { yes: "<script>alert(1)</script>" },
    dedupe_key: '"><img src=x>',
    ask_count: 2,
  }, "grant");
  assert.doesNotMatch(html, /<script>/);
  assert.match(html, /&lt;script&gt;/);
  assert.doesNotMatch(html, /<img/);
});

test("ask badge: count and last-asked time, text not color alone", () => {
  const ask = normalizeAskCount(
    { ask_count: 3, last_asked_at: "2026-12-26T20:50:00Z" });
  assert.deepEqual(ask, {
    count: 3, lastAskedAt: "2026-12-26T20:50:00Z", dedupeKey: "",
    coalescedInto: "",
  });
  const html = askCountBadgeHtml(ask, { fmtTime: (rfc) => rfc });
  assert.match(html, /class="ask-badge">asked again ×3 · last asked 2026-12-26T20:50:00Z</);
});

test("ask badge: first ask and malformed counts render nothing", () => {
  for (const payload of [
    {}, { ask_count: 1 }, { ask_count: 0 }, { ask_count: -2 },
    { ask_count: "three" }, { ask_count: {} }, { ask_count: [] },
    { ask_count: null }, { ask_count: true }, { ask_count: NaN },
    null, "x",
  ]) {
    assert.equal(normalizeAskCount(payload), null,
      JSON.stringify(payload));
    assert.equal(askCountBadgeHtml(normalizeAskCount(payload)), "");
  }
  assert.equal(askCountBadgeHtml(null), "");
  assert.equal(askCountBadgeHtml({ count: 1 }), "");
  assert.equal(askCountBadgeHtml("asked"), "");
});

test("ask badge: numeric string count, bad time drops only the time", () => {
  const ask = normalizeAskCount(
    { ask_count: "4", last_asked_at: "not a time" });
  assert.equal(ask.count, 4);
  assert.equal(ask.lastAskedAt, "");
  assert.match(askCountBadgeHtml(ask), /asked again ×4<\/span>/);
  // a throwing formatter drops the time, not the badge.
  const timed = normalizeAskCount(
    { ask_count: 2, last_asked_at: "2026-12-26T20:50:00Z" });
  const html = askCountBadgeHtml(timed,
    { fmtTime: () => { throw new Error("locale"); } });
  assert.match(html, /asked again ×2<\/span>/);
});

test("ssh card: consequence above raw detail, badge from payload", () => {
  const ssh = {
    action: "ssh", cwd: "c:/users/oz", expires_at: "2026-12-18T20:00:00Z",
    id: "ssh-1", issued_at: "2026-12-18T19:00:00Z",
    issued_by: "oz-phone-passkey", node_id: "flyusa-32",
    public_key: "ssh-ed25519 AAAA", reason: "debug",
    ttl_seconds: 3600, user: "oz",
  };
  const opts = {
    nodeId: "flyusa-32", proposalExpiresAt: "2026-12-18T19:05:00Z",
    canonicalHash: "416989e4f236e52b558192dbab3762ae6c00e2d5d43d6bd41173c4653f22312c",
    answered: false, fingerprint: "SHA256:abc", fmtTime: (rfc) => rfc,
  };
  // old payload (no opts.payload at all): template renders.
  const old = sshCardHtml(ssh, opts);
  assert.match(old, /what your answer does/);
  assert.match(old, /never a standing key/);
  assert.ok(old.indexOf("what your answer does")
    < old.indexOf("canonical hash"), "consequence above canonical detail");
  assert.ok(old.indexOf("what your answer does")
    < old.indexOf("ssh-ed25519 AAAA"), "consequence above raw key");
  // relay payload: its words + badge render.
  const relayed = sshCardHtml(ssh, {
    ...opts,
    payload: {
      consequence: { yes: "shell for the pentest window", scope: "once" },
      ask_count: 2, last_asked_at: "2026-12-26T20:50:00Z",
    },
  });
  assert.match(relayed, /shell for the pentest window/);
  assert.match(relayed, /asked again ×2 · last asked 2026-12-26T20:50:00Z/);
});

const QUEUE_PAYLOAD = {
  node_id: "flyusa-32",
  queue: {
    max_live_ssh: 1,
    live_ssh_grants: [{
      id: "grant-1", purpose: "first shell",
      fingerprint: "SHA256:aaa", expires_at: "2026-12-26T22:00:00Z",
      user: "oz",
    }],
    signable: null,
    queued: [{
      request_id: "req-2", kind: "ssh", purpose: "second shell",
      position: 1, status: "blocked-on-cap",
      ask_count: 3, last_asked_at: "2026-12-26T20:50:00Z",
      dedupe_key: "feedfacefeedfacefeedface",
    }],
  },
};

test("cap override: template consequence + entry badge, above controls", () => {
  const html = queueSectionHtml(normalizeQueueState(QUEUE_PAYLOAD),
    { fmtTime: (rfc) => rfc, open: true });
  assert.match(html, /what your answer does/);
  assert.match(html, /admission\s+is not approval/);
  assert.match(html, /cap returns to 1/);
  assert.ok(html.indexOf("what your answer does")
    < html.indexOf('id="queue-override-btn"'),
    "consequence above the sign button");
  // the queued entry's own asked-again badge, in list and picker.
  assert.equal(html.match(/asked again ×3/g).length, 2);
  assert.match(html, /last asked 2026-12-26T20:50:00Z/);
});

test("cap override: relay consequence on a bare queue payload renders", () => {
  const payload = {
    ...QUEUE_PAYLOAD,
    consequence: { yes: "admit the pentest shell", scope: "once" },
    ask_count: 2,
  };
  const html = queueSectionHtml(normalizeQueueState(payload),
    { fmtTime: (rfc) => rfc, open: true });
  assert.match(html, /admit the pentest shell/);
  assert.match(html, /asked again ×2/);
});

test("queue entries: identity object carries the asked-again badge", () => {
  // exact nested shape on signable + queued entries, no
  // entry-level ask_count/last_asked_at/dedupe_key at all.
  const payload = {
    node_id: "flyusa-32",
    queue: {
      max_live_ssh: 1,
      live_ssh_grants: [{
        id: "grant-1", purpose: "first shell",
        fingerprint: "SHA256:aaa", expires_at: "2026-12-26T22:00:00Z",
        user: "oz",
      }],
      signable: {
        request_id: "req-1", kind: "grant", purpose: "signable one",
        identity: {
          dedupe_key: "aaaaaaaabbbbbbbb", ask_count: 2,
          last_asked_at: "2026-12-26T20:40:00Z", coalesced_into: null,
          consequence: { yes: "signable yes", scope: "once" },
        },
      },
      queued: [{
        request_id: "req-2", kind: "ssh", purpose: "second shell",
        position: 1, status: "blocked-on-cap",
        identity: {
          dedupe_key: "feedfacefeedfacefeedface", ask_count: 3,
          last_asked_at: "2026-12-26T20:50:00Z",
          coalesced_into: "req-1",
          consequence: { yes: "queued yes", scope: "once" },
        },
      }],
    },
  };
  const state = normalizeQueueState(payload);
  assert.equal(state.signable.ask.count, 2);
  assert.equal(state.queued[0].ask.count, 3);
  assert.equal(state.queued[0].ask.dedupeKey,
    "feedfacefeedfacefeedface");
  assert.equal(state.queued[0].ask.coalescedInto, "req-1");
  const html = queueSectionHtml(state,
    { fmtTime: (rfc) => rfc, open: true });
  assert.match(html, /asked again ×2/);
  // queued entry badge in list and override picker.
  assert.equal(html.match(/asked again ×3/g).length, 2);
  assert.match(html, /last asked 2026-12-26T20:50:00Z/);
});

test("cap override: bare queue payload identity is the override's", () => {
  const payload = {
    ...QUEUE_PAYLOAD,
    identity: {
      dedupe_key: "overridekeyoverridekey", ask_count: 2,
      last_asked_at: "2026-12-26T20:50:00Z", coalesced_into: null,
      consequence: { yes: "admit the pentest shell", scope: "once",
        line: "yes admits one queued shell; no keeps the cap." },
    },
  };
  const state = normalizeQueueState(payload);
  assert.equal(state.consequence.source, "relay");
  assert.equal(state.ask.count, 2);
  const html = queueSectionHtml(state,
    { fmtTime: (rfc) => rfc, open: true });
  assert.match(html, /admit the pentest shell/);
  assert.match(html, /yes admits one queued shell; no keeps the cap\./);
  assert.match(html, /asked again ×2/);
});

test("cap override: proposal payload's consequence is not the override's", () => {
  // queue state embedded in an ssh proposal payload: the relay
  // consequence/ask_count there describe the ssh question, so
  // the override section renders its own template, no badge.
  const payload = {
    ...QUEUE_PAYLOAD,
    kind: "ssh",
    consequence: { yes: "ssh shell words, not override words" },
    ask_count: 5,
  };
  const state = normalizeQueueState(payload);
  assert.equal(state.consequence.source, "template");
  assert.equal(state.ask, null);
  const html = queueSectionHtml(state,
    { fmtTime: (rfc) => rfc, open: true });
  assert.doesNotMatch(html, /ssh shell words/);
  assert.doesNotMatch(html, /asked again ×5/);
  assert.match(html, /admission\s+is not approval/);
  // same for the nested identity shape: the ssh proposal's
  // identity is not the override's either.
  const nested = normalizeQueueState({
    ...QUEUE_PAYLOAD,
    kind: "ssh",
    identity: {
      dedupe_key: "sshkeysshkeysshkey", ask_count: 5,
      last_asked_at: "2026-12-26T20:50:00Z", coalesced_into: null,
      consequence: { yes: "ssh identity words", scope: "once" },
    },
  });
  assert.equal(nested.consequence.source, "template");
  assert.equal(nested.ask, null);
});

// app.js wiring pins (same source-read pattern as queue/ssh-card
// tests): each kind's renderer places the consequence block
// above its detail card, and the queued banner carries the badge.
test("app.js: consequence wired into grant/exec/update/enroll cards", () => {
  const app = readFileSync(
    new URL("../assets/app.js", import.meta.url), "utf8");
  assert.match(app, /from "\.\/consequence\.js"/);
  const placements = [
    ["grant", "<h2>grant proposal</h2>"],
    ["exec", "<h2>exec proposal</h2>"],
    ["update", "<h2>update proposal</h2>"],
    ["enroll", "<h2>enroll local-agent approver"],
  ];
  for (const [kind, heading] of placements) {
    const at = app.indexOf(`consequenceHtml(payload, "${kind}"`);
    assert.ok(at !== -1, `${kind} consequence call present`);
    assert.ok(at < app.indexOf(heading),
      `${kind} consequence above its detail card`);
  }
  // ssh goes through the pure card builder with the raw payload.
  assert.match(app, /sshCardHtml\(ssh, \{\s+payload,/);
  // queued (not signable) banner still shows asked-again.
  assert.match(app, /askCountBadgeHtml\(normalizeAskCount\(body\)/);
});
