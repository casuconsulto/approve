// approve page logic (phase 2b slice 2). renders proposals from the
// canonical bytes themselves — what oz sees is what he signs — and
// cross-checks hash/challenge/re-canonicalization before offering any
// button. narrowing re-canonicalizes and signs the narrowed bytes;
// widening is not offered and the agent refuses it regardless.
import {
  RP_ID, ORIGIN, canonicalProposalBytes, canonicalUpdateBytes,
  isDowngradeOrSame, denialCanonicalBytes,
  revokeCanonicalBytes, challengeInput, b64urlEncode, b64urlDecode,
  normalizeEnrollCode, normalizeCanonicalPath, rfc3339,
} from "./canonical.js";
import {
  RelayRefusal, relayErrorHtml, ceremonyErrorHtml, normalizeNotifyCode,
} from "./errors.js";
import { initDeck } from "./deck.js";

const RELAY = "https://mcp.casuconsulto.click/local-agent/relay/v1";
const TOOL_VERBS = {
  file_create: "C", dir_create: "C",
  file_write: "U", file_move: "U", file_copy: "U",
  file_delete: "D", dir_delete: "D",
};
const VERB_LABEL = { C: "create", U: "update", D: "delete" };

const $ = (sel) => document.querySelector(sel);
const esc = (s) => String(s).replace(/[&<>"']/g,
  (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

function status(html, cls = "") {
  $("#status").innerHTML = html ? `<div class="banner ${cls}">${html}</div>` : "";
}
function show(view) {
  for (const v of ["home", "request", "enroll", "deck"]) {
    $("#view-" + v).hidden = v !== view;
  }
}
async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}
async function sha256hexOfString(s) {
  const digest = await sha256(new TextEncoder().encode(s));
  return [...digest].map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function challengeFor(canonical, nonceRaw, nodeId) {
  return sha256(challengeInput(canonical, nonceRaw, nodeId));
}
async function relayFetch(path, options = {}) {
  let resp;
  try {
    resp = await fetch(RELAY + path, {
      ...options,
      headers: { "content-type": "application/json", ...(options.headers || {}) },
    });
  } catch {
    return { status: 0, body: null }; // network failure, see errors.js
  }
  let body = null;
  try { body = await resp.json(); } catch { /* non-json */ }
  return { status: resp.status, body };
}
function assertionOf(cred) {
  return {
    credential_id: b64urlEncode(cred.rawId),
    authenticator_data: b64urlEncode(cred.response.authenticatorData),
    client_data_json: b64urlEncode(cred.response.clientDataJSON),
    signature: b64urlEncode(cred.response.signature),
  };
}
async function getAssertion(challenge, allowCredentials) {
  if (!window.PublicKeyCredential) {
    throw new Error("this browser has no passkey support (webauthn unavailable)");
  }
  const publicKey = {
    challenge, rpId: RP_ID, userVerification: "required", timeout: 120000,
  };
  if (allowCredentials) publicKey.allowCredentials = allowCredentials;
  const cred = await navigator.credentials.get({ publicKey });
  if (!cred) throw new Error("no credential returned");
  return cred;
}
// relay failures arrive as RelayRefusal (already worded); everything
// else in these catch blocks is the passkey ceremony itself.
const ceremonyError = ceremonyErrorHtml;
function rememberNode(nodeId) {
  try { localStorage.setItem("approve.node_id", nodeId); } catch { /* private mode */ }
}
function fmtTime(rfc) {
  const d = new Date(rfc);
  return d.toLocaleString([], { hour12: false }) + " (" + rfc + ")";
}
function broadPath(p) {
  // c:/ , c:/users, c:/users/oz, //host/share — shallow = broad.
  const rest = p.replace(/^[a-z]:/, "").replace(/^\/\/[^/]+\/[^/]+/, "");
  return rest.split("/").filter(Boolean).length <= 2;
}

// --- proposal ------------------------------------------------------------

async function loadProposal(requestId) {
  show("request");
  status("fetching proposal…");
  const { status: code, body } = await relayFetch(
    "/page/proposals/" + encodeURIComponent(requestId));
  if (code !== 200 || !body) {
    status(relayErrorHtml("proposal-load", code === 200 ? 502 : code), "red");
    return;
  }
  rememberNode(body.node_id);
  // cross-checks: page and agent must agree on the exact bytes, or
  // nothing gets signed. fail loud, fail closed.
  const problems = [];
  if (body.rp_id !== RP_ID || body.origin !== ORIGIN) {
    problems.push("rp/origin mismatch in relay payload");
  }
  // path normalization form is the agent's declaration, never guessed:
  // windows agents lowercase canonical paths, posix agents keep case.
  const pathMode = body.path_normalization === "posix" ? "posix" : "windows";
  let parsed = null;
  try { parsed = JSON.parse(body.canonical_bytes); }
  catch { problems.push("canonical bytes do not parse"); }
  if (parsed !== null
      && (typeof parsed !== "object" || Array.isArray(parsed))) {
    problems.push("canonical bytes are not a proposal object");
    parsed = null;
  }
  // kind comes from the canonical bytes themselves (action field),
  // never from the summary: the summary is only a hint for the
  // doorbell, and a hint that contradicts the bytes is a refusal,
  // not a rendering choice. grants carry no action field; updates
  // carry action="update". anything else is not signable here.
  const summaryKind = body.proposal && typeof body.proposal === "object"
    ? body.proposal.kind : undefined;
  if (summaryKind !== undefined
      && summaryKind !== "grant" && summaryKind !== "update") {
    problems.push("unknown proposal kind in relay payload");
  }
  const isUpdate = !!parsed && parsed.action === "update";
  if (parsed && parsed.action !== undefined && !isUpdate) {
    problems.push("canonical action is not a proposal kind this page signs");
  }
  if (summaryKind === "update" && parsed && !isUpdate) {
    problems.push("summary says update but canonical bytes are not an update");
  }
  if (summaryKind === "grant" && isUpdate) {
    problems.push("summary says grant but canonical bytes are an update");
  }
  if (parsed) {
    const recanonicalized = isUpdate
      ? canonicalUpdateBytes(parsed)
      : canonicalProposalBytes(parsed, pathMode);
    if (recanonicalized !== body.canonical_bytes) {
      problems.push("page re-canonicalization disagrees with agent bytes");
    }
    if (await sha256hexOfString(body.canonical_bytes) !== body.canonical_hash) {
      problems.push("canonical hash mismatch");
    }
    const challenge = await challengeFor(
      body.canonical_bytes, b64urlDecode(body.nonce_b64url), body.node_id);
    if (b64urlEncode(challenge) !== body.challenge_b64url) {
      problems.push("challenge mismatch");
    }
    if (isUpdate) validateUpdateFields(parsed, body, problems);
  }
  if (problems.length) {
    status("<strong>refusing to render for signing:</strong> " +
      problems.map(esc).join("; ") +
      ". nothing signed. tell tacitus — this is a bug or a tampered relay.", "red");
    return;
  }
  status("");
  if (isUpdate) renderUpdateProposal(body, parsed);
  else renderProposal(body, parsed, pathMode);
}

// field-shape gate for update bytes, on top of the byte-exact
// cross-checks: a well-signed shape oz cannot read (non-https url,
// truncated hash, another node) must refuse before buttons, not
// render as a plausible update.
function validateUpdateFields(update, payload, problems) {
  const strings = ["current_version", "exe_sha256", "expires_at", "id",
    "issued_at", "issued_by", "node_id", "url", "version", "zip_sha256"];
  for (const field of strings) {
    if (typeof update[field] !== "string" || !update[field]) {
      problems.push(`update field ${field} missing`);
    }
  }
  if (typeof update.changelog !== "string") {
    problems.push("update field changelog missing");
  }
  if (typeof update.rollback !== "boolean") {
    problems.push("update field rollback is not a boolean");
  }
  for (const field of ["zip_sha256", "exe_sha256"]) {
    if (typeof update[field] === "string"
        && !/^[0-9a-fA-F]{64}$/.test(update[field])) {
      problems.push(`update field ${field} is not a sha256`);
    }
  }
  if (typeof update.url === "string" && !update.url.startsWith("https://")) {
    problems.push("update url is not https");
  }
  if (update.issued_by !== "oz-phone-passkey") {
    problems.push("update issued_by is not oz-phone-passkey");
  }
  if (update.node_id !== payload.node_id) {
    problems.push("update node_id does not match relay payload node");
  }
  for (const field of ["issued_at", "expires_at"]) {
    if (typeof update[field] === "string"
        && Number.isNaN(Date.parse(update[field]))) {
      problems.push(`update field ${field} is not a time`);
    }
  }
}

function hashCell(hash) {
  const short = hash.slice(0, 16) + "…" + hash.slice(-8);
  return `<span class="mono">${esc(short)}</span>
    <details><summary>full hash</summary>
    <span class="mono hash-full">${esc(hash)}</span></details>`;
}

// signed self-update (phase 2b.2): rendered from the canonical bytes
// only, no narrowing (an update is exact or refused), destructive
// styling throughout because approving is code execution on the node.
function renderUpdateProposal(payload, update) {
  const downgrade = update.rollback
    || isDowngradeOrSame(update.version, update.current_version);

  $("#proposal").innerHTML = `
    ${payload.answered ? `<div class="banner">this proposal already has an
      answer in the mailbox. answering again replaces it until the agent
      collects it; the agent burns the nonce on whatever it processes.</div>` : ""}
    <div class="banner red"><strong>self-update: code execution.</strong>
      approving installs and runs a new local-agent binary on
      ${esc(payload.node_id)}. this is not a file grant — read the
      version, url, and changelog before you tap anything.</div>
    ${downgrade ? `<div class="banner red"><strong>rollback / downgrade.</strong>
      ${update.rollback ? "the signed proposal flags this as a rollback. " : ""}
      ${isDowngradeOrSame(update.version, update.current_version)
        ? `v${esc(update.version)} is not newer than the running
           v${esc(update.current_version)}. ` : ""}
      older code may re-open fixed holes; approve only if that is the point.</div>` : ""}
    <div class="card danger-zone">
      <h2>update proposal</h2>
      <dl class="scope">
        <dt>version</dt>
        <dd class="reason mono">v${esc(update.current_version)}
          → v${esc(update.version)}</dd>
        <dt>changelog</dt>
        <dd class="changelog">${esc(update.changelog) || "(none)"}</dd>
        <dt>node</dt><dd class="mono">${esc(payload.node_id)}</dd>
        <dt>download url</dt>
        <dd class="mono hash-full">${esc(update.url)}</dd>
        <dt>zip sha256</dt><dd>${hashCell(update.zip_sha256)}</dd>
        <dt>exe sha256</dt><dd>${hashCell(update.exe_sha256)}</dd>
        <dt>rollback</dt><dd>${update.rollback ? "yes — downgrade" : "no"}</dd>
        <dt>issued</dt><dd>${esc(fmtTime(update.issued_at))}</dd>
        <dt>update expires</dt><dd>${esc(fmtTime(update.expires_at))}</dd>
        <dt>proposal expires (answer by)</dt>
        <dd>${esc(fmtTime(payload.expires_at))}
          · <span class="countdown" id="countdown"></span></dd>
        <dt>update id</dt><dd class="mono">${esc(update.id)}</dd>
        <dt>canonical hash</dt>
        <dd class="mono">${esc(payload.canonical_hash.slice(0, 16))}…</dd>
      </dl>
    </div>

    <div class="signing">you are signing <strong>exactly this update</strong>:
      v${esc(update.current_version)} → v${esc(update.version)} from the url
      above, zip <span class="mono">${esc(update.zip_sha256.slice(0, 16))}…</span>,
      exe <span class="mono">${esc(update.exe_sha256.slice(0, 16))}…</span>.
      no narrowing: a different version, url, or hash needs a fresh proposal.</div>
    <button id="approve-btn" class="danger">${downgrade
      ? "approve rollback/downgrade with passkey"
      : "approve update with passkey"}</button>

    <div class="card">
      <h2>deny</h2>
      <label for="denial-text">why (optional, signed with the denial)</label>
      <textarea id="denial-text" maxlength="512"
        placeholder="not now — ask after iop"></textarea>
      <button id="deny-btn" class="deny">deny with passkey</button>
      <p class="mut">a signed denial tells the agent no, in writing.
      silence also denies: the proposal expires on its own and the
      running version stays.</p>
    </div>`;

  let expired = false;
  const deadline = new Date(payload.expires_at).getTime();
  const tick = () => {
    const left = Math.max(0, Math.round((deadline - Date.now()) / 1000));
    const el = $("#countdown");
    if (el) el.textContent = left > 0
      ? `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")} left`
      : "expired";
    if (left <= 0 && !expired) {
      expired = true;
      $("#approve-btn").disabled = true;
      $("#deny-btn").disabled = true;
      status("<strong>proposal expired.</strong> nothing signed; " +
        "ask tacitus to propose again.", "red");
    }
  };
  tick();
  const timer = setInterval(tick, 1000);
  const nonce = b64urlDecode(payload.nonce_b64url);
  const finish = (html) => {
    clearInterval(timer);
    $("#proposal").innerHTML = "";
    status(html, "ok");
  };

  $("#approve-btn").addEventListener("click", async () => {
    if (expired) return;
    // kind-confusion guard at the tap, not just at render: this
    // button only ever signs bytes whose action is "update", and
    // only the exact bytes that were cross-checked and rendered.
    if (update.action !== "update"
        || canonicalUpdateBytes(update) !== payload.canonical_bytes) {
      status("<strong>refusing to sign:</strong> update bytes changed " +
        "under the page. nothing signed; reload the proposal.", "red");
      return;
    }
    $("#approve-btn").disabled = true;
    try {
      const challenge = await challengeFor(
        payload.canonical_bytes, nonce, payload.node_id);
      const cred = await getAssertion(challenge);
      const { status: code } = await relayFetch(
        "/page/proposals/" + encodeURIComponent(payload.request_id) + "/response",
        { method: "POST", body: JSON.stringify({
          kind: "approval", request_id: payload.request_id,
          update, assertion: assertionOf(cred),
        }) });
      if (code !== 200) throw new RelayRefusal(relayErrorHtml("update-answer", code));
      finish("<strong>update signed and sent.</strong> the agent verifies " +
        "the signature and both hashes before installing exactly " +
        "v" + esc(update.version) + ", or refuses loudly in its audit log.");
    } catch (err) {
      status(ceremonyError(err), "red");
      $("#approve-btn").disabled = false;
    }
  });

  $("#deny-btn").addEventListener("click", async () => {
    if (expired) return;
    const text = $("#denial-text").value.trim();
    if (text.length > 512 || /[\u2028\u2029]/.test(text)) {
      status("denial text too long or contains a line-separator character.", "red");
      return;
    }
    $("#deny-btn").disabled = true;
    try {
      const canonical = denialCanonicalBytes(payload.request_id, payload.node_id, text);
      const challenge = await challengeFor(canonical, nonce, payload.node_id);
      const cred = await getAssertion(challenge);
      const { status: code } = await relayFetch(
        "/page/proposals/" + encodeURIComponent(payload.request_id) + "/response",
        { method: "POST", body: JSON.stringify({
          kind: "denial", request_id: payload.request_id,
          denial_text: text, assertion: assertionOf(cred),
        }) });
      if (code !== 200) throw new RelayRefusal(relayErrorHtml("update-answer", code));
      finish("<strong>denial signed and sent.</strong> nothing was " +
        "updated; the running version stays.");
    } catch (err) {
      status(ceremonyError(err), "red");
      $("#deny-btn").disabled = false;
    }
  });
}

function renderProposal(payload, grant, pathMode = "windows") {
  const effectiveTools = grant.tools.length
    ? grant.tools
    : Object.keys(TOOL_VERBS).filter((t) => grant.verbs.includes(TOOL_VERBS[t]));
  const state = {
    verbs: new Set(grant.verbs),
    tools: new Set(effectiveTools),
    paths: grant.paths.map((p) => ({ orig: p, included: true, subfolder: "" })),
    recursive: new Set(grant.recursive_paths),
    ttl: "keep",
    hardDelete: grant.hard_delete,
    backups: grant.backups,
  };
  const destructive = grant.verbs.includes("D") || grant.hard_delete;
  const broad = grant.paths.filter(broadPath);

  $("#proposal").innerHTML = `
    ${payload.answered ? `<div class="banner">this proposal already has an
      answer in the mailbox. answering again replaces it until the agent
      collects it; the agent burns the nonce on whatever it processes.</div>` : ""}
    ${destructive ? `<div class="banner red"><strong>destructive scope.</strong>
      ${grant.verbs.includes("D") ? "delete verb requested. " : ""}
      ${grant.hard_delete ? "hard delete: no trash, no undo. " : ""}
      read the paths before you tap anything.</div>` : ""}
    ${broad.length ? `<div class="banner red"><strong>broad paths:</strong>
      ${broad.map((p) => `<span class="path">${esc(p)}</span>`).join(", ")}
      — shallow scope covers a lot of disk.</div>` : ""}
    ${grant.headful || grant.urls.length ? `<div class="banner red">
      <strong>urls/headful scope</strong> is not issuable in this phase;
      the agent will refuse even a signed approval.</div>` : ""}
    <div class="card">
      <h2>grant proposal</h2>
      <dl class="scope">
        <dt>reason (tacitus, in chat first)</dt>
        <dd class="reason">${esc(grant.reason)}</dd>
        <dt>node</dt><dd class="mono">${esc(payload.node_id)}</dd>
        <dt>verbs</dt>
        <dd>${grant.verbs.map((v) =>
          `<span class="verb ${v.toLowerCase()}">${v} ${VERB_LABEL[v]}</span>`).join("")}</dd>
        <dt>paths</dt>
        <dd>${grant.paths.map((p) =>
          `<div class="path ${broadPath(p) ? "broad" : ""}">${esc(p)}</div>`).join("")}</dd>
        ${grant.recursive_paths.length ? `<dt>recursive delete inside</dt>
        <dd>${grant.recursive_paths.map((p) =>
          `<div class="path">${esc(p)}</div>`).join("")}</dd>` : ""}
        <dt>tools</dt>
        <dd class="mono">${grant.tools.length ? grant.tools.map(esc).join(", ")
          : "all tools of the verbs above (" + effectiveTools.map(esc).join(", ") + ")"}</dd>
        <dt>backups before overwrite</dt><dd>${grant.backups ? "yes" : "no"}</dd>
        <dt>hard delete</dt><dd>${grant.hard_delete ? "yes — permanent" : "no — trash"}</dd>
        <dt>grant expires</dt><dd>${esc(fmtTime(grant.expires_at))}</dd>
        <dt>proposal expires (answer by)</dt>
        <dd>${esc(fmtTime(payload.expires_at))}
          · <span class="countdown" id="countdown"></span></dd>
        <dt>grant id</dt><dd class="mono">${esc(grant.id)}</dd>
        <dt>canonical hash</dt>
        <dd class="mono">${esc(payload.canonical_hash.slice(0, 16))}…</dd>
      </dl>
    </div>

    <fieldset>
      <legend>narrow it (optional — widening is not offered)</legend>
      <label>verbs</label>
      <div id="narrow-verbs">${grant.verbs.map((v) => `
        <label class="check"><input type="checkbox" data-verb="${v}" checked>
        ${v} ${VERB_LABEL[v]}</label>`).join("")}</div>
      <label>tools</label>
      <div id="narrow-tools">${effectiveTools.map((t) => `
        <label class="check"><input type="checkbox" data-tool="${esc(t)}" checked>
        <span class="mono">${esc(t)}</span> (${TOOL_VERBS[t]})</label>`).join("")}</div>
      <label>paths</label>
      <div id="narrow-paths">${state.paths.map((p, i) => `
        <label class="check"><input type="checkbox" data-path="${i}" checked>
        <span class="path">${esc(p.orig)}</span></label>
        <div class="subfolder"><input type="text" data-subfolder="${i}"
          placeholder="narrow to subfolder (optional, e.g. scratch)"
          autocomplete="off" autocapitalize="none" spellcheck="false"></div>`).join("")}</div>
      ${grant.recursive_paths.length ? `<label>recursive delete</label>
      <div id="narrow-recursive">${grant.recursive_paths.map((p) => `
        <label class="check"><input type="checkbox" data-recursive="${esc(p)}" checked>
        <span class="path">${esc(p)}</span></label>`).join("")}</div>` : ""}
      <label for="narrow-ttl">grant lifetime</label>
      <select id="narrow-ttl">
        <option value="keep">keep expiry (${esc(grant.expires_at)})</option>
        <option value="5">expire 5 minutes from now</option>
        <option value="10">expire 10 minutes from now</option>
        <option value="15">expire 15 minutes from now</option>
      </select>
      ${grant.hard_delete ? `<label class="check">
        <input type="checkbox" id="narrow-harddelete">
        turn hard delete off (trash instead)</label>` : ""}
      ${!grant.backups ? `<label class="check">
        <input type="checkbox" id="narrow-backups">
        turn backups on</label>` : ""}
    </fieldset>

    <div class="signing" id="signing-summary"></div>
    <button id="approve-btn" class="primary">approve with passkey</button>

    <div class="card">
      <h2>deny</h2>
      <label for="denial-text">why (optional, signed with the denial)</label>
      <textarea id="denial-text" maxlength="512"
        placeholder="not now — ask after iop"></textarea>
      <button id="deny-btn" class="deny">deny with passkey</button>
      <p class="mut">a signed denial starts a 15-minute cooldown before
      tacitus can propose again. silence also denies: the proposal
      expires on its own.</p>
    </div>`;

  const signedProposal = () => {
    const errors = [];
    const verbs = ["C", "U", "D"].filter((v) => state.verbs.has(v));
    if (!verbs.length) errors.push("no verbs selected");
    const toolsChecked = effectiveTools.filter(
      (t) => state.tools.has(t) && verbs.includes(TOOL_VERBS[t]));
    for (const v of verbs) {
      if (!toolsChecked.some((t) => TOOL_VERBS[t] === v)) {
        errors.push(`verb ${v} selected but none of its tools are`);
      }
    }
    // tools: [] means "all tools of the verbs" — only send that when it
    // is exactly what is checked and the proposal itself was unnarrowed.
    const allVerbTools = Object.keys(TOOL_VERBS)
      .filter((t) => verbs.includes(TOOL_VERBS[t]));
    const tools = (!grant.tools.length
      && toolsChecked.length === allVerbTools.length) ? [] : toolsChecked;
    if (grant.tools.length && !tools.length) {
      errors.push("dropping the tool narrowing entirely would widen — pick at least one tool");
    }
    const paths = [];
    for (const p of state.paths) {
      if (!p.included) continue;
      const sub = p.subfolder.trim().replace(/^\/+|\/+$/g, "");
      const narrowed = sub ? normalizeCanonicalPath(p.orig + "/" + sub, pathMode !== "posix") : p.orig;
      const inside = narrowed === p.orig
        || narrowed.startsWith(p.orig.endsWith("/") ? p.orig : p.orig + "/");
      if (!inside) errors.push(`subfolder escapes ${p.orig}`);
      else paths.push(narrowed);
    }
    if (!paths.length) errors.push("no paths selected");
    const recursive = grant.recursive_paths.filter(
      (rp) => state.recursive.has(rp) && paths.includes(rp));
    let expiresAt = grant.expires_at;
    if (state.ttl !== "keep") {
      const sooner = new Date(Date.now() + Number(state.ttl) * 60000);
      if (sooner < new Date(grant.expires_at)) expiresAt = rfc3339(sooner);
    }
    const signed = {
      id: grant.id, verbs, paths, tools,
      urls: grant.urls, headful: grant.headful,
      hard_delete: state.hardDelete, backups: state.backups,
      recursive_paths: recursive, issued_by: grant.issued_by,
      issued_at: grant.issued_at, expires_at: expiresAt,
      reason: grant.reason,
    };
    return { signed, errors };
  };

  const refresh = async () => {
    const { signed, errors } = signedProposal();
    const canonical = canonicalProposalBytes(signed, pathMode);
    const narrowed = canonical !== payload.canonical_bytes;
    const hash = await sha256hexOfString(canonical);
    $("#signing-summary").innerHTML = errors.length
      ? `<strong>cannot sign:</strong> ${errors.map(esc).join("; ")}`
      : `you are signing ${narrowed ? "<strong>the narrowed scope</strong>" : "the proposal as-is"}:
         ${signed.verbs.join("")} on ${signed.paths.map((p) =>
           `<span class="path">${esc(p)}</span>`).join(", ")}
         until ${esc(signed.expires_at)} ·
         canonical <span class="mono">${hash.slice(0, 16)}…</span>`;
    $("#approve-btn").disabled = errors.length > 0 || expired;
    $("#approve-btn").textContent = narrowed
      ? "approve narrowed scope with passkey" : "approve with passkey";
  };

  let expired = false;
  const deadline = new Date(payload.expires_at).getTime();
  const tick = () => {
    const left = Math.max(0, Math.round((deadline - Date.now()) / 1000));
    const el = $("#countdown");
    if (el) el.textContent = left > 0
      ? `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")} left`
      : "expired";
    if (left <= 0 && !expired) {
      expired = true;
      status("<strong>proposal expired.</strong> nothing signed; " +
        "ask tacitus to propose again.", "red");
      refresh();
    }
  };
  tick();
  const timer = setInterval(tick, 1000);

  const bind = (selector, fn) => document.querySelectorAll(selector)
    .forEach((el) => el.addEventListener("change", () => { fn(el); refresh(); }));
  bind("[data-verb]", (el) => el.checked
    ? state.verbs.add(el.dataset.verb) : state.verbs.delete(el.dataset.verb));
  bind("[data-tool]", (el) => el.checked
    ? state.tools.add(el.dataset.tool) : state.tools.delete(el.dataset.tool));
  bind("[data-path]", (el) => { state.paths[Number(el.dataset.path)].included = el.checked; });
  bind("[data-recursive]", (el) => el.checked
    ? state.recursive.add(el.dataset.recursive)
    : state.recursive.delete(el.dataset.recursive));
  document.querySelectorAll("[data-subfolder]").forEach((el) =>
    el.addEventListener("input", () => {
      state.paths[Number(el.dataset.subfolder)].subfolder = el.value;
      refresh();
    }));
  $("#narrow-ttl").addEventListener("change", (e) => {
    state.ttl = e.target.value; refresh();
  });
  const hd = $("#narrow-harddelete");
  if (hd) hd.addEventListener("change", () => {
    state.hardDelete = !hd.checked; refresh();
  });
  const bk = $("#narrow-backups");
  if (bk) bk.addEventListener("change", () => {
    state.backups = bk.checked; refresh();
  });
  refresh();

  const nonce = b64urlDecode(payload.nonce_b64url);
  const finish = (html) => {
    clearInterval(timer);
    $("#proposal").innerHTML = "";
    status(html, "ok");
  };

  $("#approve-btn").addEventListener("click", async () => {
    const { signed, errors } = signedProposal();
    if (errors.length || expired) return;
    if (grant.action !== undefined) {
      status("<strong>refusing to sign:</strong> grant bytes carry an " +
        "action field. nothing signed; reload the proposal.", "red");
      return;
    }
    $("#approve-btn").disabled = true;
    try {
      const canonical = canonicalProposalBytes(signed, pathMode);
      const challenge = await challengeFor(canonical, nonce, payload.node_id);
      const cred = await getAssertion(challenge);
      const { status: code } = await relayFetch(
        "/page/proposals/" + encodeURIComponent(payload.request_id) + "/response",
        { method: "POST", body: JSON.stringify({
          kind: "approval", request_id: payload.request_id,
          proposal: signed, assertion: assertionOf(cred),
        }) });
      if (code !== 200) throw new RelayRefusal(relayErrorHtml("proposal-answer", code));
      finish("<strong>signed and sent.</strong> the agent verifies the " +
        "signature against the enrolled key and issues exactly this scope, " +
        "or refuses loudly in its audit log. tacitus sees the outcome via " +
        "grant_status.");
    } catch (err) {
      status(ceremonyError(err), "red");
      $("#approve-btn").disabled = false;
    }
  });

  $("#deny-btn").addEventListener("click", async () => {
    if (expired) return;
    const text = $("#denial-text").value.trim();
    if (text.length > 512 || /[\u2028\u2029]/.test(text)) {
      status("denial text too long or contains a line-separator character.", "red");
      return;
    }
    $("#deny-btn").disabled = true;
    try {
      const canonical = denialCanonicalBytes(payload.request_id, payload.node_id, text);
      const challenge = await challengeFor(canonical, nonce, payload.node_id);
      const cred = await getAssertion(challenge);
      const { status: code } = await relayFetch(
        "/page/proposals/" + encodeURIComponent(payload.request_id) + "/response",
        { method: "POST", body: JSON.stringify({
          kind: "denial", request_id: payload.request_id,
          denial_text: text, assertion: assertionOf(cred),
        }) });
      if (code !== 200) throw new RelayRefusal(relayErrorHtml("proposal-answer", code));
      finish("<strong>denial signed and sent.</strong> 15-minute cooldown " +
        "before the next proposal. nothing was granted.");
    } catch (err) {
      status(ceremonyError(err), "red");
      $("#deny-btn").disabled = false;
    }
  });
}

// --- enrollment ----------------------------------------------------------

async function loadEnrollment(enrollmentId, prefilledCode = "") {
  show("enroll");
  status("fetching enrollment…");
  const { status: code, body } = await relayFetch(
    "/page/enrollments/" + encodeURIComponent(enrollmentId));
  if (code !== 200 || !body) {
    status(relayErrorHtml("enrollment-load", code === 200 ? 502 : code), "red");
    return;
  }
  if (body.rp_id !== RP_ID || body.origin !== ORIGIN) {
    status("<strong>refusing:</strong> rp/origin mismatch in relay payload.", "red");
    return;
  }
  rememberNode(body.node_id);
  status("");
  renderEnrollment(body, prefilledCode);
}

function renderEnrollment(payload, prefilledCode) {
  $("#enrollment").innerHTML = `
    ${payload.answered ? `<div class="banner">an enrollment answer is already
      in the mailbox. submitting again replaces it until the agent collects
      it; the local fingerprint confirmation is the real gate.</div>` : ""}
    <div class="card">
      <h2>enroll passkey “${esc(payload.key_name)}”</h2>
      <dl class="scope">
        <dt>node</dt><dd class="mono">${esc(payload.node_id)}</dd>
        <dt>ceremony expires</dt><dd>${esc(fmtTime(payload.expires_at))}
          · <span class="countdown" id="countdown"></span></dd>
      </dl>
      <p>type the one-time code from the elevated local cli. the page checks
      it against the ceremony hash before your phone creates anything, then
      registers the passkey and proves it with a test signature.</p>
      <label for="enroll-code">one-time code</label>
      <input id="enroll-code" type="text" autocomplete="off"
        autocapitalize="none" spellcheck="false" placeholder="xxxxx-xxxxx"
        value="${esc(prefilledCode)}">
      <button id="enroll-btn" class="primary">register passkey</button>
      <p class="mut">registering does not activate the key. afterwards the
      cli shows a fingerprint; confirm it there, at the machine, or the key
      cannot approve anything. that step is what makes a relay that raced
      its own key in visible instead of silent.</p>
    </div>`;

  let expired = false;
  const deadline = new Date(payload.expires_at).getTime();
  const tick = () => {
    const left = Math.max(0, Math.round((deadline - Date.now()) / 1000));
    const el = $("#countdown");
    if (el) el.textContent = left > 0
      ? `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")} left`
      : "expired";
    if (left <= 0 && !expired) {
      expired = true;
      $("#enroll-btn").disabled = true;
      status("<strong>ceremony expired.</strong> start a fresh one in the cli.", "red");
    }
  };
  tick();
  const timer = setInterval(tick, 1000);

  $("#enroll-btn").addEventListener("click", async () => {
    if (expired) return;
    const code = normalizeEnrollCode($("#enroll-code").value);
    if (!code) { status("enter the one-time code first.", "red"); return; }
    if (await sha256hexOfString(code) !== payload.code_hash) {
      status("<strong>code does not match this ceremony.</strong> " +
        "check the cli window; nothing was registered.", "red");
      return;
    }
    $("#enroll-btn").disabled = true;
    try {
      if (!window.PublicKeyCredential) {
        throw new Error("this browser has no passkey support");
      }
      status("creating passkey — approve on your phone…");
      const cred = await navigator.credentials.create({ publicKey: {
        rp: { id: RP_ID, name: "local-agent approval" },
        user: {
          id: b64urlDecode(payload.user_id_b64url),
          name: payload.user_name, displayName: payload.user_name,
        },
        challenge: b64urlDecode(payload.attest_challenge_b64url),
        pubKeyCredParams: [
          { type: "public-key", alg: -7 },
          { type: "public-key", alg: -8 },
          { type: "public-key", alg: -257 },
        ],
        authenticatorSelection: {
          userVerification: "required", residentKey: "preferred",
        },
        attestation: "none",
        timeout: 120000,
      } });
      if (!cred) throw new Error("no credential returned");
      status("passkey created — now the test signature…");
      const test = await getAssertion(
        b64urlDecode(payload.test_challenge_b64url),
        [{ type: "public-key", id: cred.rawId }]);
      const { status: code2 } = await relayFetch(
        "/page/enrollments/" + encodeURIComponent(payload.enrollment_id) + "/response",
        { method: "POST", body: JSON.stringify({
          kind: "enrollment", enrollment_id: payload.enrollment_id, code,
          attestation: {
            credential_id: b64urlEncode(cred.rawId),
            attestation_object: b64urlEncode(cred.response.attestationObject),
            client_data_json: b64urlEncode(cred.response.clientDataJSON),
          },
          test_assertion: assertionOf(test),
        }) });
      if (code2 !== 200) throw new RelayRefusal(relayErrorHtml("enrollment-answer", code2));
      clearInterval(timer);
      $("#enrollment").innerHTML = "";
      status("<strong>registered and test-signed.</strong> the key cannot " +
        "approve anything yet: go to the elevated cli on the laptop and " +
        "confirm the fingerprint it shows for “" + esc(payload.key_name) +
        "”. if that fingerprint is not this ceremony, cancel enrollment " +
        "there instead.", "ok");
    } catch (err) {
      status(ceremonyError(err), "red");
      $("#enroll-btn").disabled = false;
    }
  });
}


// --- notifications: the doorbell (phase 2b.1 slice C) -------------------
//
// push tells oz a proposal exists and opens it on tap; it carries no
// authority. subscribing needs a one-time code from the local cli
// (`local-agent approve notify-code`) so the relay only rings devices
// oz enrolled at the machine. every failure here leaves the approval
// flow untouched — worst case tacitus keeps sending links in chat.

function registerServiceWorker() {
  if (!("serviceWorker" in navigator)) return Promise.resolve(null);
  return navigator.serviceWorker.register("/sw.js", { scope: "/" })
    .catch(() => null); // doorbell failure must never break approval
}

async function fetchVapidKey() {
  const { status: code, body } = await relayFetch("/page/push/vapid-public-key");
  if (code === 200 && body && typeof body.public_key === "string") {
    const raw = b64urlDecode(body.public_key);
    // uncompressed p-256 point: 65 bytes, 0x04 prefix. anything else
    // is a relay bug; subscribing with it would fail cryptically.
    if (raw.length === 65 && raw[0] === 4) return { key: raw };
    return { malformed: true };
  }
  return { errorStatus: code === 200 ? 502 : code };
}

function initNotify(params) {
  const card = $("#notify-card");
  const btn = $("#notify-btn");
  const input = $("#notify-code");
  const say = (html, cls = "") => {
    $("#notify-status").innerHTML =
      html ? `<div class="banner ${cls}">${html}</div>` : "";
  };
  if (params.get("notify") === "1") {
    card.classList.add("highlight");
    card.scrollIntoView({ block: "start" });
  }

  const standalone = (window.matchMedia ? window.matchMedia("(display-mode: standalone)").matches : false)
    || navigator.standalone === true;
  const ios = /iphone|ipad|ipod/i.test(navigator.userAgent)
    || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
  const supported = "serviceWorker" in navigator
    && "PushManager" in window && "Notification" in window;
  if (!supported) {
    btn.disabled = true; input.disabled = true;
    say(ios && !standalone
      ? "<strong>add this page to your home screen first.</strong> ios " +
        "only allows push for installed web apps: tap share, then " +
        "“add to home screen”, open approve from its icon, and enable " +
        "notifications there. approving from the browser tab still works."
      : "<strong>this browser can't do web push.</strong> no service " +
        "worker / push manager here, so no doorbell. approving proposals " +
        "from chat links still works.", "red");
    return;
  }
  if (Notification.permission === "denied") {
    btn.disabled = true; input.disabled = true;
    say("<strong>notifications are blocked for this site.</strong> the " +
      "browser won't ask again from here — unblock notifications for " +
      "approve.casuconsulto.click in browser/site settings, then reload. " +
      "approving proposals is unaffected.", "red");
    return;
  }

  let vapid = null; // {key} once fetched; refetched on click if missing
  (async () => {
    const [reg, fetched] = await Promise.all([
      registerServiceWorker(), fetchVapidKey(),
    ]);
    if (fetched.malformed) {
      btn.disabled = true; input.disabled = true;
      say("<strong>notifications not available yet.</strong> the relay " +
        "sent a malformed push key. tell tacitus; approving proposals " +
        "is unaffected.", "red");
      return;
    }
    if (fetched.errorStatus && fetched.errorStatus !== 0) {
      // relay push slice not landed (404) or relay error: say so and
      // stop, rather than letting oz burn a code on a dead endpoint.
      btn.disabled = true; input.disabled = true;
      say(relayErrorHtml("notify-vapid", fetched.errorStatus), "red");
      return;
    }
    if (fetched.key) vapid = fetched;
    else say(relayErrorHtml("notify-vapid", 0), "red"); // retry on tap
    const existing = reg
      ? await reg.pushManager.getSubscription().catch(() => null)
      : null;
    if (existing && vapid) {
      btn.textContent = "re-register notifications";
      say("<strong>this device is already subscribed.</strong> the " +
        "doorbell should ring on the next proposal. entering a fresh " +
        "code and tapping re-registers it with the relay (do this if " +
        "the relay restarted or pushes stopped).", "ok");
    }
  })();

  btn.addEventListener("click", async () => {
    const code = normalizeNotifyCode(input.value);
    if (!code) {
      say("enter the one-time code from " +
        "<code>local-agent approve notify-code</code> first.", "red");
      return;
    }
    btn.disabled = true;
    try {
      const permission = await Notification.requestPermission();
      if (permission !== "granted") {
        say("<strong>notification permission not granted.</strong> " +
          "without it there is no doorbell; approving proposals from " +
          "chat links still works. tap again to be asked again, or " +
          "check site settings if the browser stopped asking.", "red");
        return;
      }
      if (!vapid) {
        const fetched = await fetchVapidKey();
        if (!fetched.key) {
          say(fetched.malformed
            ? "<strong>notifications not available yet.</strong> the " +
              "relay sent a malformed push key. tell tacitus."
            : relayErrorHtml("notify-vapid", fetched.errorStatus), "red");
          return;
        }
        vapid = fetched;
      }
      const reg = await registerServiceWorker()
        || await navigator.serviceWorker.ready;
      let sub = await reg.pushManager.getSubscription();
      if (!sub) {
        try {
          sub = await reg.pushManager.subscribe({
            userVisibleOnly: true, applicationServerKey: vapid.key,
          });
        } catch (err) {
          // an existing subscription under a rotated vapid key blocks
          // subscribing; drop it and retry once with the current key.
          const stale = await reg.pushManager.getSubscription();
          if (err.name !== "InvalidStateError" || !stale) throw err;
          await stale.unsubscribe();
          sub = await reg.pushManager.subscribe({
            userVisibleOnly: true, applicationServerKey: vapid.key,
          });
        }
      }
      const json = sub.toJSON();
      const { status: httpCode } = await relayFetch("/page/push/subscribe", {
        method: "POST",
        body: JSON.stringify({
          code,
          subscription: {
            endpoint: json.endpoint,
            keys: { p256dh: json.keys.p256dh, auth: json.keys.auth },
          },
        }),
      });
      if (httpCode !== 200) {
        say(relayErrorHtml("notify-subscribe", httpCode), "red");
        return;
      }
      input.value = "";
      btn.textContent = "re-register notifications";
      say("<strong>doorbell on.</strong> this device gets a push when " +
        "tacitus proposes a grant; tapping it opens the proposal here. " +
        "the notification approves nothing — your passkey still decides, " +
        "and ignoring it still denies by timeout.", "ok");
    } catch (err) {
      say("<strong>couldn't enable notifications:</strong> " +
        esc((err && err.message) || err) +
        ". approving proposals is unaffected.", "red");
    } finally {
      btn.disabled = false;
    }
  });
}

// --- home: enroll by code, revoke all ------------------------------------

function renderHome(params) {
  show("home");
  // deck section: pending + recently resolved laptop cards, or
  // the passcode login when there is no live session.
  initDeck({ mode: "home", show, status, esc });
  initNotify(params);
  const saved = (() => {
    try { return localStorage.getItem("approve.node_id") || ""; }
    catch { return ""; }
  })();
  $("#home-node").value = params.get("node") || saved;

  $("#home-enroll-btn").addEventListener("click", async () => {
    const code = normalizeEnrollCode($("#home-code").value);
    if (!code) { status("enter the one-time code from the cli.", "red"); return; }
    status("looking up ceremony…");
    const hash = await sha256hexOfString(code);
    const { status: httpCode, body } = await relayFetch(
      "/page/enrollments/by-code/" + hash);
    if (httpCode !== 200 || !body) {
      status(relayErrorHtml("enrollment-lookup", httpCode === 200 ? 502 : httpCode), "red");
      return;
    }
    loadEnrollment(body.enrollment_id, $("#home-code").value);
  });

  $("#home-revoke-btn").addEventListener("click", async () => {
    const nodeId = $("#home-node").value.trim();
    if (!nodeId) { status("enter the node id first.", "red"); return; }
    $("#home-revoke-btn").disabled = true;
    try {
      const nonce = crypto.getRandomValues(new Uint8Array(16));
      const issuedAt = rfc3339(new Date());
      const canonical = revokeCanonicalBytes(nodeId, issuedAt);
      const challenge = await challengeFor(canonical, nonce, nodeId);
      const cred = await getAssertion(challenge);
      const { status: httpCode } = await relayFetch("/page/revocations", {
        method: "POST",
        body: JSON.stringify({
          node_id: nodeId,
          message: {
            kind: "revoke_all", node_id: nodeId, issued_at: issuedAt,
            nonce: b64urlEncode(nonce), assertion: assertionOf(cred),
          },
        }),
      });
      if (httpCode !== 200) throw new RelayRefusal(relayErrorHtml("revocation", httpCode));
      rememberNode(nodeId);
      status("<strong>revoke-all signed and sent</strong> for node " +
        esc(nodeId) + ". the agent picks it up on its next poll cycle " +
        "(while a proposal/enrollment is open, or on the next " +
        "grant_propose/grant_status); live grants also expire on their " +
        "own clocks meanwhile.", "ok");
    } catch (err) {
      status(ceremonyError(err), "red");
    } finally {
      $("#home-revoke-btn").disabled = false;
    }
  });
}

// --- boot ------------------------------------------------------------------

registerServiceWorker(); // doorbell; never blocks or breaks approval
const params = new URLSearchParams(location.search);
if (params.get("request")) loadProposal(params.get("request"));
else if (params.get("enroll")) loadEnrollment(params.get("enroll"));
else if (params.get("deck")) {
  initDeck({ mode: "detail", phoneId: params.get("deck"), show, status, esc });
} else renderHome(params);
