// byte-parity check: page canonicalization vs the agent's fixture
// vectors (testdata/canonical-fixtures.json, copied from local-agent).
// if this fails, approvals would fail closed agent-side; fix the page,
// never the vectors. run: node --test tests/
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import {
  normalizeWindowsPath, canonicalProposalBytes, denialCanonicalBytes,
  revokeCanonicalBytes, enrollCanonicalBytes, challengeInput,
  b64urlEncode, b64urlDecode, normalizeEnrollCode,
} from "../assets/canonical.js";

const fx = JSON.parse(readFileSync(
  new URL("../testdata/canonical-fixtures.json", import.meta.url), "utf8"));

const sha256hex = (s) => createHash("sha256").update(s, "utf8").digest("hex");
const challenge = (canonical, nonceB64, nodeId) => b64urlEncode(
  createHash("sha256")
    .update(challengeInput(canonical, b64urlDecode(nonceB64), nodeId))
    .digest());

test("windows path vectors", () => {
  for (const v of fx.windows_path_vectors) {
    assert.equal(normalizeWindowsPath(v.input), v.normalized, v.input);
  }
});

test("proposal vectors: bytes, hash, challenge", () => {
  for (const v of fx.proposal_vectors) {
    const bytes = canonicalProposalBytes(v.proposal);
    assert.equal(bytes, v.canonical_bytes, v.name);
    assert.equal(sha256hex(bytes), v.canonical_sha256, v.name);
    assert.equal(challenge(bytes, v.nonce_b64url, v.node_id),
      v.challenge_b64url, v.name);
    // re-canonicalizing the parsed canonical bytes is a fixed point
    // (the page renders + re-signs from parsed canonical form).
    assert.equal(canonicalProposalBytes(JSON.parse(bytes)), bytes, v.name);
  }
});

test("denial vectors", () => {
  for (const v of fx.denial_vectors) {
    const bytes = denialCanonicalBytes(v.request_id, v.node_id, v.denial_text);
    assert.equal(bytes, v.canonical_bytes, v.name);
    assert.equal(challenge(bytes, v.nonce_b64url, v.node_id),
      v.challenge_b64url, v.name);
  }
});

test("revoke vectors", () => {
  for (const v of fx.revoke_vectors) {
    const bytes = revokeCanonicalBytes(v.node_id, v.issued_at);
    assert.equal(bytes, v.canonical_bytes, v.name);
    assert.equal(challenge(bytes, v.nonce_b64url, v.node_id),
      v.challenge_b64url, v.name);
  }
});

test("enrollment vectors", () => {
  for (const v of fx.enrollment_vectors) {
    const bytes = enrollCanonicalBytes(v.action, v.enrollment_id, v.node_id);
    assert.equal(bytes, v.canonical_bytes, v.name);
    assert.equal(challenge(bytes, v.nonce_b64url, v.node_id),
      v.challenge_b64url, v.name);
  }
});

test("enroll code normalization matches agent", () => {
  assert.equal(normalizeEnrollCode(" ABCDE-FGHJK "), "abcdefghjk");
  assert.equal(normalizeEnrollCode("abcde fghjk"), "abcdefghjk");
});

// posix path normalization (slice 3 integration proof): a linux agent
// keeps case in canonical bytes and declares path_normalization=posix
// in the relay payload; the page must re-canonicalize identically or
// it refuses to render. windows vectors above pin the other form.
import { normalizePosixPath } from "../assets/canonical.js";

test("posix path vectors: case and backslashes preserved", () => {
  assert.equal(normalizePosixPath("/home/oz/Downloads/la-drill/"),
    "/home/oz/Downloads/la-drill");
  assert.equal(normalizePosixPath("/home/oz/./Downloads/../Desktop"),
    "/home/oz/Desktop");
  assert.equal(normalizePosixPath("//Host/Share/Dir"), "//Host/Share/Dir");
  assert.equal(normalizePosixPath("/home/oz/back\\slash"), "/home/oz/back\\slash");
  assert.equal(normalizePosixPath("/"), "/");
});

test("posix proposal bytes keep mixed-case paths", () => {
  const proposal = {
    id: "grant-1", verbs: ["D"], paths: ["/home/oz/Downloads/la-drill"],
    tools: ["file_delete"], urls: [], headful: false, hard_delete: false,
    backups: true, recursive_paths: [], issued_by: "oz-phone-passkey",
    issued_at: "2026-12-15T18:00:00Z", expires_at: "2026-12-15T18:10:00Z",
    reason: "proof",
  };
  const posix = canonicalProposalBytes(proposal, "posix");
  assert.ok(posix.includes("/home/oz/Downloads/la-drill"), posix);
  // the windows form lowercases: exactly the mismatch that made linux
  // proposals unrenderable before the payload declared the form.
  const windows = canonicalProposalBytes(proposal, "windows");
  assert.ok(windows.includes("/home/oz/downloads/la-drill"), windows);
  assert.notEqual(posix, windows);
  // re-canonicalizing parsed posix bytes is a fixed point
  assert.equal(canonicalProposalBytes(JSON.parse(posix), "posix"), posix);
});

// signed self-update (phase 2b.2): canonical bytes are the shared
// contract with the agent producer — compact json, sorted keys, no
// html escaping. the fixture vector below is pinned as an exact
// string; if this fails, fix the page, never the vector.
import {
  canonicalUpdateBytes, compareVersions, isDowngradeOrSame,
} from "../assets/canonical.js";

const UPDATE_FIXTURE = {
  action: "update",
  changelog: "drill",
  current_version: "0.3.2-phase2b1",
  exe_sha256: "aa".repeat(32),
  expires_at: "2026-12-16T08:00:00Z",
  id: "update-test",
  issued_at: "2026-12-16T07:55:00Z",
  issued_by: "oz-phone-passkey",
  node_id: "FLYUSA-32",
  rollback: false,
  url: "https://github.com/ozmos343/local-agent/releases/download/" +
    "v0.3.3-phase2b2/local-agent-windows-amd64.zip",
  version: "0.3.3-phase2b2",
  zip_sha256: "bb".repeat(32),
};

test("update fixture vector: exact canonical bytes", () => {
  // expected built independently from the sorted-key construction:
  // keys sorted, each value JSON.stringify'd, joined compactly.
  const sorted = {};
  for (const key of Object.keys(UPDATE_FIXTURE).sort()) {
    sorted[key] = UPDATE_FIXTURE[key];
  }
  const expected = JSON.stringify(sorted);
  const bytes = canonicalUpdateBytes(UPDATE_FIXTURE);
  assert.equal(bytes, expected);
  assert.equal(bytes,
    '{"action":"update","changelog":"drill",' +
    '"current_version":"0.3.2-phase2b1",' +
    '"exe_sha256":"' + "aa".repeat(32) + '",' +
    '"expires_at":"2026-12-16T08:00:00Z","id":"update-test",' +
    '"issued_at":"2026-12-16T07:55:00Z",' +
    '"issued_by":"oz-phone-passkey","node_id":"FLYUSA-32",' +
    '"rollback":false,' +
    '"url":"https://github.com/ozmos343/local-agent/releases/' +
    'download/v0.3.3-phase2b2/local-agent-windows-amd64.zip",' +
    '"version":"0.3.3-phase2b2",' +
    '"zip_sha256":"' + "bb".repeat(32) + '"}');
  // re-canonicalizing parsed bytes is a fixed point (page renders
  // and signs from parsed canonical form)
  assert.equal(canonicalUpdateBytes(JSON.parse(bytes)), bytes);
  // hash + challenge derive the same way as grants
  assert.equal(sha256hex(bytes), sha256hex(expected));
  assert.equal(
    challenge(bytes, "AAECAwQFBgcICQoLDA0ODw", "FLYUSA-32"),
    b64urlEncode(createHash("sha256").update(challengeInput(
      bytes, b64urlDecode("AAECAwQFBgcICQoLDA0ODw"), "FLYUSA-32")).digest()));
});

test("update canonicalization: no html escaping, rollback bool, action forced", () => {
  const tricky = {
    ...UPDATE_FIXTURE,
    changelog: 'fix <b> & "quotes" — ünïcode',
    rollback: true,
  };
  const bytes = canonicalUpdateBytes(tricky);
  assert.ok(bytes.includes('"changelog":"fix <b> & \\"quotes\\" — ünïcode"'), bytes);
  assert.ok(bytes.includes('"rollback":true'), bytes);
  assert.equal(canonicalUpdateBytes(JSON.parse(bytes)), bytes);
  // kind confusion: a non-update action in the input never survives
  // re-canonicalization, so agent bytes with action!=update refuse.
  const confused = canonicalUpdateBytes({ ...UPDATE_FIXTURE, action: "grant" });
  assert.ok(confused.startsWith('{"action":"update"'), confused);
  // extra fields are dropped, missing rollback reads false — both
  // make re-canonicalization disagree with non-contract bytes.
  const extra = canonicalUpdateBytes({ ...UPDATE_FIXTURE, exec: "rm" });
  assert.ok(!extra.includes("exec"), extra);
});

test("version compare drives the downgrade warning", () => {
  assert.ok(compareVersions("0.3.3-phase2b2", "0.3.2-phase2b1") > 0);
  assert.ok(compareVersions("0.3.2-phase2b1", "0.3.3-phase2b2") < 0);
  assert.equal(compareVersions("0.3.3", "v0.3.3"), 0);
  assert.ok(compareVersions("0.3.10", "0.3.9") > 0);
  assert.ok(compareVersions("0.3.3", "0.3.3-phase2b2") > 0);
  assert.ok(compareVersions("0.3.3-phase2b2", "0.3.3-phase2b1") > 0);
  assert.equal(isDowngradeOrSame("0.3.3-phase2b2", "0.3.2-phase2b1"), false);
  assert.equal(isDowngradeOrSame("0.3.2-phase2b1", "0.3.2-phase2b1"), true);
  assert.equal(isDowngradeOrSame("0.3.1", "0.3.2-phase2b1"), true);
});
