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
