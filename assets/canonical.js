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

// port of normalizeCanonicalPath(p, windows=true): backslashes to
// slashes, volume (c:) or unc (//host/share) prefix preserved through
// cleaning, whole path lowercased. the page always uses the windows
// form; the agent's canonical bytes do too on the lenovo.
export function normalizeWindowsPath(p) {
  p = String(p).replaceAll("\\", "/");
  let prefix = "";
  let rest = p;
  if (p.length >= 2 && p[1] === ":") {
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
  return (prefix + cleanPath(rest)).toLowerCase();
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
export function canonicalProposalBytes(proposal) {
  const paths = sortedDedup((proposal.paths || []).map(normalizeWindowsPath));
  const recursive = sortedDedup(
    (proposal.recursive_paths || []).map(normalizeWindowsPath));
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
