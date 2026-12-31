// canonical encoding for local-agent phone approval (phase 2b slice 2).
//
// this is the security boundary on the page side: the bytes built here
// are the bytes oz's passkey signs (via the challenge), and the agent
// re-derives them independently and refuses on any disagreement. the
// rules mirror local-agent grant.go/approve.go exactly and are pinned
// by testdata/canonical-fixtures.json (copied from the agent repo);
// tests/canonical.test.mjs proves byte parity against every vector.
//
// pure functions, no dom, no fetch: loaded by the page and by node.

export const RP_ID = "approve.casuconsulto.click";
export const ORIGIN = "https://approve.casuconsulto.click";

// go path.Clean semantics (posix): resolve . and .., collapse slashes,
// no trailing slash except root. "" -> ".", "/" -> "/".
function cleanPath(p) {
  const rooted = p.startsWith("/");
  const out = [];
  for (const seg of p.split("/")) {
    if (seg === "" || seg === ".") continue;
    if (seg === "..") {
      if (out.length && out[out.length - 1] !== "..") out.pop();
      else if (!rooted) out.push("..");
      continue;
    }
    out.push(seg);
  }
  const joined = (rooted ? "/" : "") + out.join("/");
  if (joined === "") return ".";
  return joined;
}

// port of the agent's normalizeCanonicalPath(p, windows): windows form
// converts backslashes, preserves volume (c:) or unc (//host/share)
// prefix through cleaning, and lowercases the whole path; posix form
// preserves the unc-style prefix but keeps case and backslashes (linux
// paths are case-sensitive; lowercasing them in canonical bytes would
// sign a scope naming a different directory). which form applies is
// the agent's call, declared in the relay payload as
// path_normalization ("windows" | "posix") — the page must never
// guess, because guessing wrong makes every approval fail closed.
// found by the slice 3 integration proof: a linux agent's mixed-case
// paths could not render on this page at all.
export function normalizeCanonicalPath(p, windows = true) {
  p = String(p);
  if (windows) p = p.replaceAll("\\", "/");
  let prefix = "";
  let rest = p;
  if (windows && p.length >= 2 && p[1] === ":") {
    prefix = p.slice(0, 2);
    rest = p.slice(2);
  } else if (p.startsWith("//")) {
    const parts = p.slice(2).split("/", 3);
    // split with limit drops the remainder in js (unlike go SplitN);
    // recompute the third part from the original string.
    if (parts.length >= 2) {
      prefix = "//" + parts[0] + "/" + parts[1];
      const after = p.slice(2 + parts[0].length + 1 + parts[1].length);
      rest = after === "" ? "" : after; // "/dir/..." or ""
    }
  }
  if (rest === "") rest = "/";
  const out = prefix + cleanPath(rest);
  return windows ? out.toLowerCase() : out;
}

export function normalizeWindowsPath(p) {
  return normalizeCanonicalPath(p, true);
}

export function normalizePosixPath(p) {
  return normalizeCanonicalPath(p, false);
}

function sortedDedup(items) {
  return [...new Set(items)].sort();
}

function canonicalVerbs(verbs) {
  return ["C", "U", "D"].filter((v) => verbs.includes(v));
}

// canonical proposal bytes: sorted keys, every field explicit, no
// whitespace, JSON.stringify string semantics (no html escaping).
// proposal fields as in the grant json; times rfc3339 utc strings.
// pathMode is the agent-declared path_normalization from the relay
// payload ("windows" default for payloads that predate the field).
export function canonicalProposalBytes(proposal, pathMode = "windows") {
  const normalize = (p) => normalizeCanonicalPath(p, pathMode !== "posix");
  const paths = sortedDedup((proposal.paths || []).map(normalize));
  const recursive = sortedDedup(
    (proposal.recursive_paths || []).map(normalize));
  const obj = {
    backups: !!proposal.backups,
    expires_at: proposal.expires_at,
    hard_delete: !!proposal.hard_delete,
    headful: !!proposal.headful,
    id: proposal.id,
    issued_at: proposal.issued_at,
    issued_by: proposal.issued_by,
    paths,
    reason: proposal.reason,
    recursive_paths: recursive,
    tools: sortedDedup(proposal.tools || []),
    urls: sortedDedup(proposal.urls || []),
    verbs: canonicalVerbs(proposal.verbs || []),
  };
  // keys above are already in sorted order; JSON.stringify preserves
  // insertion order for string keys.
  return JSON.stringify(obj);
}

// canonical update bytes (phase 2b.2 signed self-update): compact
// json, sorted keys, no html escaping (JSON.stringify semantics),
// every field explicit. action is forced to "update" here, never
// copied from input: if the agent's bytes carried any other action,
// re-canonicalization disagrees and the page refuses — a grant can
// never be signed as an update or vice versa. field set is the
// shared contract with the agent's update producer; do not add,
// drop, or rename fields without changing both sides.
export function canonicalUpdateBytes(update) {
  const obj = {
    action: "update",
    changelog: update.changelog,
    current_version: update.current_version,
    exe_sha256: update.exe_sha256,
    expires_at: update.expires_at,
    id: update.id,
    issued_at: update.issued_at,
    issued_by: update.issued_by,
    node_id: update.node_id,
    rollback: !!update.rollback,
    url: update.url,
    version: update.version,
    zip_sha256: update.zip_sha256,
  };
  // keys above are already in sorted order.
  return JSON.stringify(obj);
}

// canonical exec bytes (phase 3 program-allowlist jobs): compact
// json, sorted keys, no html escaping, every field explicit. the
// signed exec object is {entries, cwd, max_job_seconds,
// max_concurrent, reason, id, issued_at, issued_by, expires_at};
// entries are {program, args, env} with args an argv template of
// literal strings and typed slot objects (enum/int/path). program,
// cwd, and path-slot `under` are paths and normalize like grant
// paths (agent-declared path_normalization); entry order, argv
// order, and enum values are preserved exactly as signed (entry
// index is meaning), while env names sort+dedup like grant tools
// (agent canonical_exec_rules, fixture-pinned). action/node_id ride
// along only when the agent's bytes carry action="exec" (the agent
// always sends both, update pattern); a foreign action never
// survives re-canonicalization,
// so kind-confused bytes refuse instead of rendering.
function canonicalExecArg(arg, normalize) {
  if (typeof arg === "string") return arg;
  if (!arg || typeof arg !== "object") return arg;
  if (arg.kind === "enum") {
    return { kind: "enum", slot: arg.slot, values: arg.values };
  }
  if (arg.kind === "int") {
    return { kind: "int", max: arg.max, min: arg.min, slot: arg.slot };
  }
  if (arg.kind === "path") {
    return {
      kind: "path", slot: arg.slot,
      under: typeof arg.under === "string" ? normalize(arg.under) : arg.under,
    };
  }
  // unknown slot kind: keep only kind+slot so re-canonicalization
  // disagrees with any fuller agent bytes and the page refuses.
  return { kind: arg.kind, slot: arg.slot };
}

export function canonicalExecBytes(exec, pathMode = "windows") {
  const normalize = (p) => normalizeCanonicalPath(p, pathMode !== "posix");
  const entries = (Array.isArray(exec.entries) ? exec.entries : []).map(
    (entry) => ({
      args: (Array.isArray(entry.args) ? entry.args : []).map(
        (arg) => canonicalExecArg(arg, normalize)),
      env: Array.isArray(entry.env) ? sortedDedup(entry.env) : entry.env,
      program: typeof entry.program === "string"
        ? normalize(entry.program) : entry.program,
    }));
  const obj = {};
  if (exec.action === "exec") obj.action = "exec";
  obj.cwd = typeof exec.cwd === "string" ? normalize(exec.cwd) : exec.cwd;
  obj.entries = entries;
  obj.expires_at = exec.expires_at;
  obj.id = exec.id;
  obj.issued_at = exec.issued_at;
  obj.issued_by = exec.issued_by;
  obj.max_concurrent = exec.max_concurrent;
  obj.max_job_seconds = exec.max_job_seconds;
  if (exec.action === "exec") obj.node_id = exec.node_id;
  obj.reason = exec.reason;
  // keys above are inserted in sorted order (action, cwd, entries,
  // expires_at, id, issued_at, issued_by, max_concurrent,
  // max_job_seconds, node_id, reason).
  return JSON.stringify(obj);
}

// canonical ssh bytes (phase 3.5 temporary full shell): compact
// json, alphabetical keys, no html escaping, every field explicit.
// the signed ssh object is exactly {action:"ssh", cwd, expires_at,
// id, issued_at, issued_by, node_id, public_key, reason,
// ttl_seconds, user} (spec section 5). cwd normalizes like grant
// paths (agent-declared path_normalization; windows form is
// lowercase forward-slash). action is forced to "ssh" here, never
// copied from input: if the agent's bytes carried any other action,
// re-canonicalization disagrees and the page refuses — a grant,
// update, or exec can never be signed as ssh or vice versa. the key
// fingerprint is not a signed field: it is a pure function of
// public_key (sshKeyFingerprint below), derived and cross-checked,
// never trusted from the relay summary.
export function canonicalSshBytes(ssh, pathMode = "windows") {
  const normalize = (p) => normalizeCanonicalPath(p, pathMode !== "posix");
  const obj = {
    action: "ssh",
    cwd: typeof ssh.cwd === "string" ? normalize(ssh.cwd) : ssh.cwd,
    expires_at: ssh.expires_at,
    id: ssh.id,
    issued_at: ssh.issued_at,
    issued_by: ssh.issued_by,
    node_id: ssh.node_id,
    public_key: ssh.public_key,
    reason: ssh.reason,
    ttl_seconds: ssh.ttl_seconds,
    user: ssh.user,
  };
  // keys above are already in alphabetical order.
  return JSON.stringify(obj);
}

// hard cap the signature cannot override (spec section 5: ttl
// default 60m, hard max 240m). the page refuses to render a longer
// window for signing, same as the agent refuses to issue one.
export const SSH_TTL_MAX_SECONDS = 14400;

// parse exactly one ed25519 public key in the signed form
// "ssh-ed25519 <base64>" (no comment, no options, single space).
// returns the decoded key blob (the openssh wire form: uint32
// length + "ssh-ed25519" + uint32 length + 32 key bytes, 51 bytes
// total) or null for anything else: another key type, a comment, a
// truncated/padded-wrong blob, non-canonical base64. strictness is
// the point — the fingerprint and the authorized_keys line both
// derive from this blob, so a key the page cannot parse exactly is
// a key oz never signs for.
export function parseSshEd25519PublicKey(publicKey) {
  if (typeof publicKey !== "string") return null;
  const match = /^ssh-ed25519 ([A-Za-z0-9+/]+={0,2})$/.exec(publicKey);
  if (!match) return null;
  let blob;
  try {
    const bin = atob(match[1]);
    blob = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) blob[i] = bin.charCodeAt(i);
  } catch {
    return null;
  }
  // canonical base64 only: re-encoding the blob must reproduce the
  // signed text byte for byte (padding included).
  let bin = "";
  for (const b of blob) bin += String.fromCharCode(b);
  if (btoa(bin) !== match[1]) return null;
  if (blob.length !== 51) return null;
  const u32 = (off) => (blob[off] << 24) | (blob[off + 1] << 16)
    | (blob[off + 2] << 8) | blob[off + 3];
  if (u32(0) !== 11) return null;
  const type = String.fromCharCode(...blob.subarray(4, 15));
  if (type !== "ssh-ed25519") return null;
  if (u32(15) !== 32) return null;
  return blob;
}

export function isValidSshEd25519PublicKey(publicKey) {
  return parseSshEd25519PublicKey(publicKey) !== null;
}

// openssh fingerprint: "SHA256:" + base64(sha256(decoded key blob))
// with padding stripped — exactly what ssh-keygen -lf prints and
// what the agent derives from the same public_key. async because
// crypto.subtle is; returns null for an unparseable key.
export async function sshKeyFingerprint(publicKey) {
  const blob = parseSshEd25519PublicKey(publicKey);
  if (!blob) return null;
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", blob));
  let bin = "";
  for (const b of digest) bin += String.fromCharCode(b);
  return "SHA256:" + btoa(bin).replace(/=+$/, "");
}

// field-shape gate for ssh bytes, on top of the byte-exact
// cross-checks: caps the signature cannot override agent-side are
// re-checked here so oz never signs a shell window the agent would
// refuse (or worse, one this page rendered misleadingly). returns a
// list of problem strings; empty means renderable. nodeId is the
// relay payload's node (the bytes must name the same node the
// challenge binds), pathMode the agent-declared normalization.
export function validateSshFields(ssh, nodeId, pathMode = "windows") {
  const problems = [];
  if (!ssh || typeof ssh !== "object" || Array.isArray(ssh)) {
    return ["ssh object is not an object"];
  }
  if (ssh.action !== "ssh") {
    problems.push("ssh action is not \"ssh\"");
  }
  for (const field of ["cwd", "expires_at", "id", "issued_at",
      "issued_by", "node_id", "public_key", "reason", "user"]) {
    if (typeof ssh[field] !== "string" || !ssh[field]) {
      problems.push(`ssh field ${field} missing`);
    }
  }
  if (ssh.issued_by !== undefined
      && ssh.issued_by !== "oz-phone-passkey") {
    problems.push("ssh issued_by is not oz-phone-passkey");
  }
  if (nodeId !== undefined && ssh.node_id !== nodeId) {
    problems.push("ssh node_id does not match relay payload node");
  }
  for (const field of ["issued_at", "expires_at"]) {
    if (typeof ssh[field] === "string"
        && Number.isNaN(Date.parse(ssh[field]))) {
      problems.push(`ssh field ${field} is not a time`);
    }
  }
  if (typeof ssh.issued_at === "string"
      && typeof ssh.expires_at === "string"
      && !Number.isNaN(Date.parse(ssh.issued_at))
      && !Number.isNaN(Date.parse(ssh.expires_at))
      && Date.parse(ssh.expires_at) <= Date.parse(ssh.issued_at)) {
    problems.push("ssh expires_at is not after issued_at");
  }
  if (!Number.isInteger(ssh.ttl_seconds)
      || ssh.ttl_seconds < 1 || ssh.ttl_seconds > SSH_TTL_MAX_SECONDS) {
    problems.push(
      `ssh ttl_seconds is not an integer in 1..${SSH_TTL_MAX_SECONDS}`);
  }
  const absolute = (p) => typeof p === "string"
    && (pathMode === "posix" ? p.startsWith("/")
      : /^[a-z]:\//i.test(p) || p.startsWith("//"));
  if (typeof ssh.cwd === "string" && ssh.cwd && !absolute(ssh.cwd)) {
    problems.push("ssh cwd is not an absolute path");
  }
  if (typeof ssh.public_key === "string" && ssh.public_key
      && !isValidSshEd25519PublicKey(ssh.public_key)) {
    problems.push(
      "ssh public_key is not exactly one ed25519 key " +
      "(\"ssh-ed25519 <base64>\", no comment)");
  }
  // the login is config-recorded agent-side; page-side it only has
  // to be one plain account name (domain\user allowed), never
  // whitespace or shell syntax dressed as a user.
  if (typeof ssh.user === "string" && ssh.user
      && !/^[A-Za-z0-9._-]+(\\[A-Za-z0-9._-]+)?$/.test(ssh.user)) {
    problems.push("ssh user is not a plain login name");
  }
  if (typeof ssh.reason === "string"
      && /[\u0000\u2028\u2029]/.test(ssh.reason)) {
    problems.push("ssh reason contains a refused character");
  }
  return problems;
}

// summary cross-check: the relay payload's ssh object (top-level
// `ssh`, wire contract, or `proposal.ssh`) must be the same scope
// as the canonical bytes. a summary that disagrees with the signed
// bytes is a refusal, not a rendering choice. `kind` is the relay
// discriminator, not a canonical field, and a summary fingerprint
// is checked by the caller against the derived one (it is not a
// signed field, so it never enters re-canonicalization).
export function sshSummaryProblems(ssh, payload, pathMode = "windows") {
  const summary = (payload && payload.ssh
      && typeof payload.ssh === "object")
    ? payload.ssh
    : (payload && payload.proposal
        && typeof payload.proposal === "object"
        && payload.proposal.ssh
        && typeof payload.proposal.ssh === "object")
      ? payload.proposal.ssh : null;
  if (!summary) return [];
  const { kind: _kind, fingerprint: _fp, ...rest } = summary;
  if (rest.action !== undefined && rest.action !== "ssh") {
    return ["summary ssh object carries a non-ssh action"];
  }
  const merged = { action: "ssh", node_id: ssh.node_id, ...rest };
  return canonicalSshBytes(merged, pathMode) === payload.canonical_bytes
    ? []
    : ["summary ssh object disagrees with canonical bytes"];
}

// program basename for warnings/titles: both separators, case-folded,
// .exe stripped. "c:/python312/python.exe" -> "python".
export function programBasename(program) {
  const base = String(program).replaceAll("\\", "/")
    .replace(/\/+$/, "").split("/").pop() || "";
  return base.toLowerCase().replace(/\.exe$/, "");
}

// interpreters that are legitimate programs but whose script arg is
// code execution of that script (spec section 5): the page
// red-banners these so oz reads the argv template as code, and
// -c/-e-style literal args stay visible in the signed scope.
const INTERPRETERS = new Set(
  ["python", "python3", "node", "ruby", "perl", "php", "java"]);
export function isInterpreterProgram(program) {
  const base = programBasename(program);
  return INTERPRETERS.has(base) || /^python3\.\d+$/.test(base);
}

// shell interpreters are refused outright agent-side in v1; the page
// refuses to render one for signing too, so a relay/agent bug can
// never dress a general shell up as an allowlist entry.
const SHELLS = new Set(["cmd", "powershell", "pwsh", "bash", "sh",
  "wsl", "cscript", "wscript", "mshta", "rundll32", "regsvr32",
  // posix shells mirror the agent list (dash slipped it once:
  // /bin/sh resolving to dash, phase 3 slice 3 proof).
  "dash", "ash", "zsh", "fish", "ksh", "mksh", "csh", "tcsh"]);
export function isShellProgram(program) {
  return SHELLS.has(programBasename(program));
}

// version ordering for the rollback/downgrade warning: dotted
// numerics compare numerically (0.3.10 > 0.3.9), a leading v is
// ignored, and the suffix after "-" breaks numeric ties
// lexicographically (0.3.3-phase2b2 > 0.3.3-phase2b1). unparseable
// versions compare as plain strings so equal strings still read as
// "not newer". returns <0, 0, >0 like a comparator.
export function compareVersions(a, b) {
  const parse = (v) => {
    const text = String(v).trim().replace(/^v/i, "");
    const dash = text.indexOf("-");
    const core = dash === -1 ? text : text.slice(0, dash);
    const suffix = dash === -1 ? "" : text.slice(dash + 1);
    const parts = core.split(".");
    if (!parts.every((part) => /^\d+$/.test(part))) return null;
    return { nums: parts.map(Number), suffix };
  };
  const pa = parse(a);
  const pb = parse(b);
  if (!pa || !pb) {
    const sa = String(a);
    const sb = String(b);
    return sa < sb ? -1 : sa > sb ? 1 : 0;
  }
  const len = Math.max(pa.nums.length, pb.nums.length);
  for (let i = 0; i < len; i++) {
    const diff = (pa.nums[i] || 0) - (pb.nums[i] || 0);
    if (diff) return diff;
  }
  if (pa.suffix === pb.suffix) return 0;
  // a bare release outranks a suffixed build of the same core.
  if (!pa.suffix) return 1;
  if (!pb.suffix) return -1;
  return pa.suffix < pb.suffix ? -1 : 1;
}

// true when installing `version` over `currentVersion` is not an
// upgrade: same version or older. drives the red warning banner
// alongside the signed rollback flag.
export function isDowngradeOrSame(version, currentVersion) {
  return compareVersions(version, currentVersion) <= 0;
}

// canonical cap_override bytes (proposal queue + cap override,
// oz ruling dec 23 2026; local-agent SPEC.md): compact json,
// alphabetical keys, no html escaping, every field explicit. the
// signed object is exactly {action:"cap_override",
// admit_request_id, expires_at, id, issued_at, max_live_ssh,
// node_id}. oz signs this from the approve page queue view to
// admit one specific queued ssh proposal to signable despite the
// one-live-grant cap, raising the cap to max_live_ssh (2..256) until
// expires_at (<=4h after issued_at) or until the live count falls
// back to 1. admission is not approval: the admitted proposal
// still needs its own passkey signature over its exact scope.
// action is forced here, never copied from input, so no other
// action's bytes can re-canonicalize into an override.
export const CAP_OVERRIDE_MIN_LIVE_SSH = 2;
export const CAP_OVERRIDE_MAX_LIVE_SSH = 256;
export const CAP_OVERRIDE_MAX_SECONDS = 14400;

export function canonicalCapOverrideBytes(override) {
  const obj = {
    action: "cap_override",
    admit_request_id: override.admit_request_id,
    expires_at: override.expires_at,
    id: override.id,
    issued_at: override.issued_at,
    max_live_ssh: override.max_live_ssh,
    node_id: override.node_id,
  };
  // keys above are already in alphabetical order.
  return JSON.stringify(obj);
}

// field-shape gate for a cap_override this page is about to sign:
// the caps the agent enforces (max 2..256, window <=4h) are checked
// here too, so a page bug can never ask oz to sign a standing or
// oversized raise. returns problem strings; empty means signable.
export function validateCapOverrideFields(override, nodeId) {
  const problems = [];
  if (!override || typeof override !== "object"
      || Array.isArray(override)) {
    return ["cap_override object is not an object"];
  }
  if (override.action !== "cap_override") {
    problems.push("cap_override action is not \"cap_override\"");
  }
  for (const field of ["admit_request_id", "expires_at", "id",
      "issued_at", "node_id"]) {
    if (typeof override[field] !== "string" || !override[field]) {
      problems.push(`cap_override field ${field} missing`);
    }
  }
  if (nodeId !== undefined && override.node_id !== nodeId) {
    problems.push("cap_override node_id does not match queue node");
  }
  if (!Number.isInteger(override.max_live_ssh)
      || override.max_live_ssh < CAP_OVERRIDE_MIN_LIVE_SSH
      || override.max_live_ssh > CAP_OVERRIDE_MAX_LIVE_SSH) {
    problems.push("cap_override max_live_ssh is not an integer in "
      + `${CAP_OVERRIDE_MIN_LIVE_SSH}..${CAP_OVERRIDE_MAX_LIVE_SSH}`);
  }
  const issued = Date.parse(override.issued_at);
  const expires = Date.parse(override.expires_at);
  if (Number.isNaN(issued)) {
    problems.push("cap_override issued_at is not a time");
  }
  if (Number.isNaN(expires)) {
    problems.push("cap_override expires_at is not a time");
  }
  if (!Number.isNaN(issued) && !Number.isNaN(expires)) {
    if (expires <= issued) {
      problems.push("cap_override expires_at is not after issued_at");
    } else if (expires - issued > CAP_OVERRIDE_MAX_SECONDS * 1000) {
      problems.push("cap_override window is over "
        + `${CAP_OVERRIDE_MAX_SECONDS}s (4h)`);
    }
  }
  return problems;
}

export function denialCanonicalBytes(requestId, nodeId, denialText) {
  return JSON.stringify({
    action: "deny",
    denial_text: denialText,
    node_id: nodeId,
    request_id: requestId,
  });
}

export function revokeCanonicalBytes(nodeId, issuedAtRfc3339) {
  return JSON.stringify({
    action: "revoke_all",
    issued_at: issuedAtRfc3339,
    node_id: nodeId,
  });
}

export function enrollCanonicalBytes(action, enrollmentId, nodeId) {
  return JSON.stringify({
    action,
    enrollment_id: enrollmentId,
    node_id: nodeId,
  });
}

// challenge input: canonical_bytes_utf8 || nonce_raw || node_id_utf8.
// caller hashes with sha256 (crypto.subtle in the browser, node crypto
// in tests); the digest is the webauthn challenge.
export function challengeInput(canonicalBytes, nonceRaw, nodeId) {
  const enc = new TextEncoder();
  const a = enc.encode(canonicalBytes);
  const c = enc.encode(nodeId);
  const out = new Uint8Array(a.length + nonceRaw.length + c.length);
  out.set(a, 0);
  out.set(nonceRaw, a.length);
  out.set(c, a.length + nonceRaw.length);
  return out;
}

export function b64urlEncode(bytes) {
  let bin = "";
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  for (let i = 0; i < u8.length; i += 0x8000) {
    bin += String.fromCharCode(...u8.subarray(i, i + 0x8000));
  }
  return btoa(bin).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

export function b64urlDecode(s) {
  const b64 = s.replaceAll("-", "+").replaceAll("_", "/")
    + "=".repeat((4 - (s.length % 4)) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// enrollment code normalization, mirrors the agent: lowercase, trim,
// dashes and spaces stripped. the relay only ever sees sha256 of this
// (lookup) until the submission itself carries the code.
export function normalizeEnrollCode(code) {
  return String(code).trim().toLowerCase().replaceAll("-", "").replaceAll(" ", "");
}

// rfc3339 utc seconds, the only time form canonical bytes carry.
export function rfc3339(date) {
  return date.toISOString().replace(/\.\d{3}Z$/, "Z");
}
