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

// exec (phase 3): canonical bytes constructed from the spec section 5
// shape -- entries {program,args,env} with literal/enum/int/path
// args, cwd, max_job_seconds, max_concurrent, reason, id,
// issued_at/by, expires_at. expected bytes below were built by an
// independent sorted-key json implementation (python json.dumps
// sort_keys, compact, no html escaping); if this fails, fix the
// page, never the vector. when the agent's canonical fixtures land
// exec vectors, they replace this hand-built one.
import {
  canonicalExecBytes, programBasename, isInterpreterProgram,
  isShellProgram,
} from "../assets/canonical.js";

const EXEC_FIXTURE = {
  entries: [{
    program: "C:\\Python312\\python.exe",
    args: ["train.py",
      { slot: "epochs", kind: "int", min: 1, max: 200 },
      { slot: "mode", kind: "enum", values: ["lora", "full"] },
      { slot: "out", kind: "path", under: "C:\\Users\\oz\\lora\\out" }],
    env: ["CUDA_VISIBLE_DEVICES"],
  }],
  cwd: "C:\\Users\\oz\\lora",
  max_job_seconds: 7200,
  max_concurrent: 1,
  reason: "lora training <run> & go",
  id: "exec-20261216-210000-abc123",
  issued_at: "2026-12-16T21:00:00Z",
  issued_by: "oz-phone-passkey",
  expires_at: "2026-12-16T21:30:00Z",
};
const EXEC_CANONICAL =
  '{"cwd":"c:/users/oz/lora","entries":[{"args":["train.py",' +
  '{"kind":"int","max":200,"min":1,"slot":"epochs"},' +
  '{"kind":"enum","slot":"mode","values":["lora","full"]},' +
  '{"kind":"path","slot":"out","under":"c:/users/oz/lora/out"}],' +
  '"env":["CUDA_VISIBLE_DEVICES"],' +
  '"program":"c:/python312/python.exe"}],' +
  '"expires_at":"2026-12-16T21:30:00Z",' +
  '"id":"exec-20261216-210000-abc123",' +
  '"issued_at":"2026-12-16T21:00:00Z",' +
  '"issued_by":"oz-phone-passkey","max_concurrent":1,' +
  '"max_job_seconds":7200,"reason":"lora training <run> & go"}';

test("exec fixture vector: exact canonical bytes, hash, challenge", () => {
  const bytes = canonicalExecBytes(EXEC_FIXTURE, "windows");
  assert.equal(bytes, EXEC_CANONICAL);
  assert.equal(sha256hex(bytes),
    "e5fe38a75ed2f7d55743424873c3f3f89a315e62e3ed62c92a688b2fddabba1a");
  assert.equal(challenge(bytes, "AAECAwQFBgcICQoLDA0ODw", "flyusa-32"),
    "ET61mN1y5OmHH0-iUWW8TfsebdZvgvnz0YeRg5T6H84");
  // re-canonicalizing parsed bytes is a fixed point (page renders
  // and signs from parsed canonical form)
  assert.equal(canonicalExecBytes(JSON.parse(bytes), "windows"), bytes);
});

test("exec canonicalization: order preserved, paths normalized, posix case kept", () => {
  // entry/argv/enum order is scope: never sorted away; env sorts
  const two = {
    ...EXEC_FIXTURE,
    entries: [
      { program: "C:\\tools\\b.exe", args: ["z", "a"], env: ["ZED", "ALPHA"] },
      { program: "C:\\tools\\a.exe", args: [], env: [] },
    ],
  };
  const bytes = canonicalExecBytes(two, "windows");
  assert.ok(bytes.indexOf("b.exe") < bytes.indexOf("a.exe"), bytes);
  assert.ok(bytes.includes('"args":["z","a"]'), bytes);
  assert.ok(bytes.includes('"env":["ALPHA","ZED"]'), bytes); // env sorts+dedups
  assert.equal(canonicalExecBytes(JSON.parse(bytes), "windows"), bytes);
  // posix agent: case preserved in program/cwd/under
  const posix = canonicalExecBytes({
    ...EXEC_FIXTURE,
    cwd: "/home/oz/Lora",
    entries: [{ program: "/usr/bin/Python3", args: [], env: [] }],
  }, "posix");
  assert.ok(posix.includes('"cwd":"/home/oz/Lora"'), posix);
  assert.ok(posix.includes('"program":"/usr/bin/Python3"'), posix);
  assert.equal(canonicalExecBytes(JSON.parse(posix), "posix"), posix);
});

test("exec canonicalization: action/node variant and kind confusion", () => {
  // agent bytes carrying action="exec"+node_id (update pattern)
  // re-canonicalize byte-exact too
  const withAction = { ...EXEC_FIXTURE, action: "exec", node_id: "flyusa-32" };
  const bytes = canonicalExecBytes(withAction, "windows");
  assert.ok(bytes.startsWith('{"action":"exec","cwd":'), bytes);
  assert.ok(bytes.includes('"node_id":"flyusa-32","reason":'), bytes);
  assert.equal(canonicalExecBytes(JSON.parse(bytes), "windows"), bytes);
  // a foreign action never survives: bytes claiming action=update
  // re-canonicalize without it, so the page refuses the mismatch
  const confused = canonicalExecBytes(
    { ...EXEC_FIXTURE, action: "update", node_id: "flyusa-32" }, "windows");
  assert.ok(!confused.includes('"action"'), confused);
  assert.ok(!confused.includes('"node_id"'), confused);
  // extra fields are dropped, so non-contract bytes disagree
  const extra = canonicalExecBytes({ ...EXEC_FIXTURE, shell: "cmd" }, "windows");
  assert.ok(!extra.includes("shell"), extra);
  assert.equal(extra, EXEC_CANONICAL);
  // unknown slot kind loses its payload in re-canonicalization
  const badSlot = canonicalExecBytes({
    ...EXEC_FIXTURE,
    entries: [{ program: "C:\\tools\\a.exe", env: [],
      args: [{ slot: "x", kind: "string", pattern: ".*" }] }],
  }, "windows");
  assert.ok(!badSlot.includes("pattern"), badSlot);
});

test("interpreter and shell basename detection", () => {
  assert.equal(programBasename("C:\\Python312\\python.exe"), "python");
  assert.equal(programBasename("/usr/bin/node"), "node");
  for (const p of ["C:\\Python312\\python.exe", "python3", "/usr/bin/python3.11",
      "node.exe", "ruby", "perl.exe", "php", "java.exe"]) {
    assert.equal(isInterpreterProgram(p), true, p);
  }
  for (const p of ["ffmpeg.exe", "C:\\tools\\train.exe", "pythonw.exe"]) {
    assert.equal(isInterpreterProgram(p), false, p);
  }
  for (const p of ["cmd.exe", "C:\\Windows\\System32\\powershell.exe",
      "pwsh", "bash", "sh.exe", "wsl.exe", "rundll32.exe", "/usr/bin/dash", "zsh", "fish"]) {
    assert.equal(isShellProgram(p), true, p);
  }
  assert.equal(isShellProgram("python.exe"), false);
});

test("agent exec fixture vectors: bytes, hash, challenge", () => {
  assert.ok(fx.exec_vectors.length >= 3, "exec vectors present");
  for (const v of fx.exec_vectors) {
    const bytes = canonicalExecBytes(v.exec, v.path_normalization);
    assert.equal(bytes, v.canonical_bytes, v.name);
    assert.equal(sha256hex(bytes), v.canonical_sha256, v.name);
    assert.equal(challenge(bytes, v.nonce_b64url, v.node_id),
      v.challenge_b64url, v.name);
    assert.equal(canonicalExecBytes(JSON.parse(bytes), v.path_normalization),
      bytes, v.name);
  }
});

test("agent update fixture vectors: bytes, hash, challenge", () => {
  for (const v of fx.update_vectors) {
    const bytes = canonicalUpdateBytes(v.update);
    assert.equal(bytes, v.canonical_bytes, v.name);
    assert.equal(sha256hex(bytes), v.canonical_sha256, v.name);
    assert.equal(challenge(bytes, v.nonce_b64url, v.node_id),
      v.challenge_b64url, v.name);
  }
});

// dec 16 2026 exec drill, exact payload: page canonical bytes must
// equal the agent's pinned bytes (local-agent
// exec_page_echo_test.go drillCanonicalBytes). the drill refusal
// was agent-side raw path comparison, not canonical divergence;
// this pin keeps that proven.
test("exec drill payload: page bytes == agent pinned bytes", () => {
  const pending = {
    action: "exec", cwd: "C:\\Users\\oz\\Downloads",
    entries: [{
      program: "C:\\Windows\\System32\\ping.exe",
      args: ["-n", { slot: "count", kind: "int", min: 1, max: 30 },
        "127.0.0.1"],
      env: [],
    }],
    expires_at: "2026-12-17T06:07:58Z",
    id: "exec-20261217-065758-abcdef",
    issued_at: "2026-12-17T05:57:58Z",
    issued_by: "oz-phone-passkey",
    max_concurrent: 1, max_job_seconds: 60, node_id: "FLYUSA-32",
    reason: "first exec drill: ping localhost, output read, " +
      "mid-run kill proof (windows job object)",
  };
  const pinned = "{\"action\":\"exec\",\"cwd\":\"c:/users/oz/downloads\"," +
    "\"entries\":[{\"args\":[\"-n\",{\"kind\":\"int\",\"max\":30,\"min\":1," +
    "\"slot\":\"count\"},\"127.0.0.1\"],\"env\":[],\"program\":" +
    "\"c:/windows/system32/ping.exe\"}],\"expires_at\":" +
    "\"2026-12-17T06:07:58Z\",\"id\":\"exec-20261217-065758-abcdef\"," +
    "\"issued_at\":\"2026-12-17T05:57:58Z\",\"issued_by\":" +
    "\"oz-phone-passkey\",\"max_concurrent\":1,\"max_job_seconds\":60," +
    "\"node_id\":\"FLYUSA-32\",\"reason\":\"first exec drill: ping " +
    "localhost, output read, mid-run kill proof (windows job object)\"}";
  assert.equal(canonicalExecBytes(pending, "windows"), pinned);
  assert.equal(canonicalExecBytes(JSON.parse(pinned), "windows"), pinned);
});
