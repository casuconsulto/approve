// ssh card rendering (phase 3.5): the pure builder in
// assets/ssh-card.js is what app.js injects, so the tested wording
// is the shipped wording. the card must state the honest scope
// plainly — full shell, no confinement, ttl/purpose/audit/key
// expiry only — and show purpose, ttl, expiry, cwd-as-intent, user,
// fingerprint, and the transport restrictions.
import { test } from "node:test";
import assert from "node:assert/strict";
import { sshCardHtml, fmtSshDuration } from "../assets/ssh-card.js";

const SSH = {
  action: "ssh",
  cwd: "c:/users/oz/documents/proj",
  expires_at: "2026-12-18T20:00:00Z",
  id: "ssh-20261218-190000-a1b2c3",
  issued_at: "2026-12-18T19:00:00Z",
  issued_by: "oz-phone-passkey",
  node_id: "flyusa-32",
  public_key: "ssh-ed25519 " +
    "AAAAC3NzaC1lZDI1NTE5AAAAIFEzOVLQU6MAydp2gEC5crfD+DCgNrYhyTxPrfAv9awJ",
  reason: "sequential debug: next command depends on last output",
  ttl_seconds: 3600,
  user: "oz",
};
const OPTS = {
  nodeId: "flyusa-32",
  proposalExpiresAt: "2026-12-18T19:05:00Z",
  canonicalHash: "416989e4f236e52b558192dbab3762ae6c00e2d5d43d6bd41173c4653f22312c",
  answered: false,
  fingerprint: "SHA256:2iFSwFPx7JCuS3xkCmyWi6/75fGrZ+YWPF9f8f1dH44",
  fmtTime: (rfc) => rfc,
};

test("ssh card: red banner states full shell, no confinement", () => {
  const html = sshCardHtml(SSH, OPTS);
  assert.match(html, /banner red/);
  assert.match(html, /full user shell as\s+oz/);
  assert.match(html, /no command\s+parsing, no argv allowlist, no filesystem confinement/);
  assert.match(html, /scoping is ttl \+\s+purpose \+ audit \+ key expiry, nothing else/);
  assert.match(html, /anyone\s+holding the temporary private key/);
  assert.match(html, /danger-zone/);
});

test("ssh card: purpose, ttl, expiry, user, fingerprint shown", () => {
  const html = sshCardHtml(SSH, OPTS);
  assert.ok(html.includes(SSH.reason), html);
  assert.ok(html.includes("1h (3600s)"), html);
  assert.ok(html.includes("2026-12-18T20:00:00Z"), html); // key expiry
  assert.ok(html.includes("2026-12-18T19:05:00Z"), html); // answer by
  assert.ok(html.includes('id="countdown"'), html);
  assert.ok(html.includes(OPTS.fingerprint), html);
  assert.ok(html.includes(SSH.public_key), html);
  assert.ok(html.includes("flyusa-32"), html);
  assert.ok(html.includes(SSH.id), html);
  assert.ok(html.includes("416989e4f236e52b"), html); // canonical hash head
});

test("ssh card: cwd is declared intent, not enforced", () => {
  const html = sshCardHtml(SSH, OPTS);
  assert.ok(html.includes("c:/users/oz/documents/proj"), html);
  assert.match(html, /declared intent, audited with the grant — not\s+enforced/);
  assert.match(html, /can cd\s+anywhere/);
});

test("ssh card: transport restrictions listed as hygiene", () => {
  const html = sshCardHtml(SSH, OPTS);
  assert.match(html, /transport restrictions \(hygiene, not confinement\)/);
  assert.ok(html.includes('from="100.64.0.0/10"'), html);
  assert.ok(html.includes("no-agent-forwarding"), html);
  assert.ok(html.includes("no-port-forwarding"), html);
  assert.ok(html.includes("no-X11-forwarding"), html);
  assert.ok(html.includes("expiry-time"), html);
  assert.match(html, /does not log commands/);
});

test("ssh card: sign/deny affordances, no narrowing", () => {
  const html = sshCardHtml(SSH, OPTS);
  assert.ok(html.includes('id="approve-btn"'), html);
  assert.match(html, /approve ssh shell with passkey/);
  assert.ok(html.includes('id="deny-btn"'), html);
  assert.ok(html.includes('id="denial-text"'), html);
  assert.match(html, /no narrowing for\s+ssh/);
  assert.match(html, /silence also denies/);
  // answered banner only when the mailbox already holds an answer
  assert.ok(!html.includes("already has an"), html);
  assert.ok(sshCardHtml(SSH, { ...OPTS, answered: true })
    .includes("already has an"));
});

test("ssh card: signed fields are escaped, never raw html", () => {
  const html = sshCardHtml(
    { ...SSH, reason: '<script>alert("x")</script> & go' }, OPTS);
  assert.ok(!html.includes("<script>"), html);
  assert.ok(html.includes("&lt;script&gt;"), html);
});

test("ssh duration formatting", () => {
  assert.equal(fmtSshDuration(3600), "1h (3600s)");
  assert.equal(fmtSshDuration(14400), "4h (14400s)");
  assert.equal(fmtSshDuration(5400), "1h 30m (5400s)");
  assert.equal(fmtSshDuration(900), "15m (900s)");
  assert.equal(fmtSshDuration(90), "1m 30s (90s)");
  assert.equal(fmtSshDuration(45), "45s (45s)");
});

// app.js wiring pin (same source-read pattern as the sw.js test in
// push-payload.test.mjs): kind ssh is read from the canonical
// bytes, summary/bytes kind confusion refuses, and the signed
// answer posts the ssh object parsed from canonical bytes.
import { readFileSync } from "node:fs";

test("app.js: ssh kind from bytes, confusion refuses, posts ssh object", () => {
  const app = readFileSync(
    new URL("../assets/app.js", import.meta.url), "utf8");
  assert.ok(app.includes('const isSsh = !!parsed && parsed.action === "ssh"'));
  assert.ok(app.includes('k !== "ssh"')); // ssh is a known summary kind
  assert.ok(app.includes("summary says ${summaryKind} but canonical bytes"));
  assert.ok(app.includes("canonicalSshBytes(parsed, pathMode)"));
  assert.ok(app.includes("validateSshFields(parsed, body.node_id, pathMode)"));
  assert.ok(app.includes("sshSummaryProblems(parsed, body, pathMode)"));
  assert.ok(app.includes("renderSshProposal(body, parsed, pathMode, sshFingerprint)"));
  // approve posts the canonical-parsed ssh object, deny is unchanged
  assert.ok(app.includes("ssh, assertion: assertionOf(cred)"));
  assert.ok(app.includes('ssh.action !== "ssh"'));
});
