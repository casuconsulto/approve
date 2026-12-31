// approve page logic (phase 2b slice 2). renders proposals from the
// canonical bytes themselves — what oz sees is what he signs — and
// cross-checks hash/challenge/re-canonicalization before offering any
// button. narrowing re-canonicalizes and signs the narrowed bytes;
// widening is not offered and the agent refuses it regardless.
import {
  RP_ID, ORIGIN, canonicalProposalBytes, canonicalUpdateBytes,
  canonicalExecBytes, canonicalSshBytes, validateSshFields,
  sshSummaryProblems, sshKeyFingerprint, programBasename,
  isInterpreterProgram, isShellProgram, isDowngradeOrSame,
  denialCanonicalBytes, revokeCanonicalBytes, challengeInput,
  canonicalCapOverrideBytes, validateCapOverrideFields,
  b64urlEncode, b64urlDecode, normalizeEnrollCode,
  normalizeCanonicalPath, rfc3339,
} from "./canonical.js";
import { sshCardHtml } from "./ssh-card.js";
import {
  consequenceHtml, askCountBadgeHtml, normalizeAskCount,
} from "./consequence.js";
import {
  normalizeQueueState, queueSectionHtml, queueUnavailableHtml,
  buildCapOverride, isQueuedProposal, queuedProposalText,
  hasBlockedOnCap,
} from "./queue.js";
import { expandableHtml } from "./ui-patterns.js";
import {
  RelayRefusal, relayErrorHtml, ceremonyErrorHtml, normalizeNotifyCode,
} from "./errors.js";
import {
  initDeck, passkeyLoginOptions, buildPasskeyAssertion,
} from "./deck.js";
import {
  approverCredentialDescriptors, approverRegistryBannerHtml,
  PASSKEY_TRANSPORTS, DEVICE_BOUND_NOTE,
} from "./registries.js";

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
  if (allowCredentials) {
    // transports on every descriptor (oz dec 20 shared-auth
    // shape): internal + hybrid, so desktop ceremonies offer
    // the cross-device qr path. a caller-supplied transports
    // list is preserved as-is.
    publicKey.allowCredentials = allowCredentials.map((d) => ({
      ...d,
      transports: Array.isArray(d.transports) && d.transports.length
        ? d.transports : [...PASSKEY_TRANSPORTS],
    }));
  }
  const cred = await navigator.credentials.get({ publicKey });
  if (!cred) throw new Error("no credential returned");
  return cred;
}
// proposal signing is approver-only (registries.js): both
// registries share this rp, so without allowCredentials the
// authenticator offers the approve login passkey too, and the
// laptop refuses it as unenrolled — burning the proposal
// (dec 18 ssh incident). loadProposal sets this from the agent
// payload: null = old agent, unknown set, banner warns and oz
// picks by hand; [] = no approver enrolled, refuse before the
// ceremony with the enrollment path.
let proposalApproverDescriptors = null;
async function signingAssertion(challenge) {
  if (Array.isArray(proposalApproverDescriptors)
      && proposalApproverDescriptors.length === 0) {
    throw new Error("no local-agent approver enrolled on the " +
      "laptop (approvers.json empty) — an approve login " +
      "passkey cannot sign proposals. enroll one: elevated " +
      "cli, local-agent approve enroll --name <name>, enter " +
      "the one-time code on this page's home screen, confirm " +
      "the fingerprint in the cli, then re-propose. " +
      DEVICE_BOUND_NOTE);
  }
  return getAssertion(challenge,
    proposalApproverDescriptors || undefined);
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
  // queued/blocked proposals are not signable and carry no
  // canonical bytes yet — render queue state + cap override,
  // never signing checks against absent bytes.
  if (isQueuedProposal(body)) {
    status("");
    // the cap override below signs with the approver registry,
    // so the descriptors must be set on this path too — without
    // them the ceremony is unconstrained and oz gets offered the
    // wrong registry / nothing to sign with (dec 24).
    proposalApproverDescriptors =
      approverCredentialDescriptors(body, b64urlDecode);
    const askBadge = askCountBadgeHtml(normalizeAskCount(body), { fmtTime });
    $("#proposal").innerHTML =
      `<div class="banner"><strong>queued, not signable yet.</strong> `
      + `this ${esc(body.kind || "proposal")} proposal is `
      + `${esc(queuedProposalText(body, fmtTime))}. `
      + `it becomes signable when promoted; admission via cap `
      + `override below is not approval.${askBadge ? ` ${askBadge}` : ""}</div>`;
    renderQueueSection(body, true);
    return;
  }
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
  // kind comes from the canonical bytes themselves, never from the
  // summary alone: the summary is only a hint for the doorbell, and
  // a hint that contradicts the bytes is a refusal, not a rendering
  // choice. grants carry no action field; updates carry
  // action="update"; exec bytes carry entries+cwd+job caps (and
  // action="exec" when the agent includes it); ssh carries
  // action="ssh". anything else is not signable here, and kind
  // confusion refuses both ways: a summary naming one kind over
  // bytes of another never renders.
  const proposalSummary = body.proposal && typeof body.proposal === "object"
    ? body.proposal : {};
  const summaryKinds = [body.kind, proposalSummary.kind]
    .filter((k) => k !== undefined);
  if (summaryKinds.some((k) => k !== "grant" && k !== "update"
      && k !== "exec" && k !== "ssh")) {
    problems.push("unknown proposal kind in relay payload");
  }
  if (new Set(summaryKinds).size > 1) {
    problems.push("proposal kind fields disagree in relay payload");
  }
  const summaryKind = summaryKinds[0];
  const isUpdate = !!parsed && parsed.action === "update";
  const isExec = !!parsed && (parsed.action === "exec"
    || (Array.isArray(parsed.entries) && typeof parsed.cwd === "string"
      && "max_job_seconds" in parsed && "max_concurrent" in parsed));
  const isSsh = !!parsed && parsed.action === "ssh";
  const byteKinds = [isUpdate && "update", isExec && "exec",
    isSsh && "ssh"].filter(Boolean);
  if (parsed && parsed.action !== undefined && !byteKinds.length) {
    problems.push("canonical action is not a proposal kind this page signs");
  }
  if (byteKinds.length > 1) {
    problems.push("canonical bytes claim to be both "
      + byteKinds.join(" and "));
  }
  if (summaryKind !== undefined && parsed) {
    // grant bytes are the absence of an action kind; every other
    // summary kind must be the kind the bytes themselves claim.
    const bytesKind = byteKinds[0] || "grant";
    if (summaryKind !== bytesKind) {
      problems.push(`summary says ${summaryKind} but canonical bytes `
        + `are ${bytesKind === "grant" ? "a grant" : bytesKind}`);
    }
  }
  let sshFingerprint = null;
  if (parsed) {
    const recanonicalized = isUpdate
      ? canonicalUpdateBytes(parsed)
      : isExec
        ? canonicalExecBytes(parsed, pathMode)
        : isSsh
          ? canonicalSshBytes(parsed, pathMode)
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
    if (isExec) validateExecFields(parsed, body, pathMode, problems);
    if (isSsh) {
      problems.push(...validateSshFields(parsed, body.node_id, pathMode));
      problems.push(...sshSummaryProblems(parsed, body, pathMode));
      // fingerprint is derived from the signed public_key, never
      // trusted from the relay: any fingerprint the payload carries
      // (top level, proposal summary, or inside the summary ssh
      // object) must match the derived one or nothing renders.
      sshFingerprint = await sshKeyFingerprint(parsed.public_key);
      const summarySsh = (body.ssh && typeof body.ssh === "object")
        ? body.ssh
        : (proposalSummary.ssh
            && typeof proposalSummary.ssh === "object")
          ? proposalSummary.ssh : {};
      for (const claimed of [body.fingerprint,
          proposalSummary.fingerprint, summarySsh.fingerprint]) {
        if (claimed !== undefined && claimed !== sshFingerprint) {
          problems.push(
            "summary key fingerprint disagrees with the signed public_key");
        }
      }
      if (!sshFingerprint) {
        problems.push("ssh key fingerprint could not be derived");
      }
    }
  }
  if (problems.length) {
    status("<strong>refusing to render for signing:</strong> " +
      problems.map(esc).join("; ") +
      ". nothing signed. tell tacitus — this is a bug or a tampered relay.", "red");
    return;
  }
  status("");
  proposalApproverDescriptors =
    approverCredentialDescriptors(body, b64urlDecode);
  if (isUpdate) renderUpdateProposal(body, parsed);
  else if (isExec) renderExecProposal(body, parsed, pathMode);
  else if (isSsh) renderSshProposal(body, parsed, pathMode, sshFingerprint);
  else renderProposal(body, parsed, pathMode);
  const registryBanner = approverRegistryBannerHtml(body);
  if (registryBanner) {
    $("#proposal").insertAdjacentHTML("afterbegin",
      `<div class="banner red">${registryBanner}</div>`);
  }
  renderQueueSection(body, false);
}

// proposal queue (dec 23 2026): rendered only when the payload
// carries queue fields — an old agent's payload is untouched.
// a queue naming another node than the proposal's is refused,
// never signed from: node confusion is how an override would
// admit a proposal on the wrong machine.
function renderQueueSection(body, open) {
  const queueState = normalizeQueueState(body);
  if (!queueState) return;
  const slot = document.createElement("div");
  $("#proposal").appendChild(slot);
  if (queueState.nodeId && queueState.nodeId !== body.node_id) {
    slot.innerHTML = queueUnavailableHtml(
      "queue state names a different node than this proposal");
  } else {
    queueState.nodeId = body.node_id;
    slot.innerHTML = queueSectionHtml(queueState, { fmtTime, open });
    bindQueueOverride(queueState, () => {
      status("<strong>cap override signed and sent.</strong> " +
        "admission is not approval: the admitted proposal becomes " +
        "signable and still needs its own passkey signature. " +
        "reload this page for fresh queue state.", "ok");
    });
  }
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
    ${consequenceHtml(payload, "update", { nodeId: payload.node_id, fmtTime })}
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
      const cred = await signingAssertion(challenge);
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
      const cred = await signingAssertion(challenge);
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

// field-shape gate for exec bytes, on top of the byte-exact
// cross-checks: caps the signature cannot override agent-side are
// re-checked here so oz never signs a scope the agent would refuse
// (or worse, one this page rendered misleadingly). the summary exec
// object, when the relay payload carries one, must re-canonicalize
// to the exact signed bytes -- a summary that disagrees with the
// canonical bytes is a refusal, not a rendering choice.
function validateExecFields(exec, payload, pathMode, problems) {
  for (const field of ["cwd", "expires_at", "id", "issued_at",
      "issued_by", "reason"]) {
    if (typeof exec[field] !== "string" || !exec[field]) {
      problems.push(`exec field ${field} missing`);
    }
  }
  if (exec.issued_by !== undefined
      && exec.issued_by !== "oz-phone-passkey") {
    problems.push("exec issued_by is not oz-phone-passkey");
  }
  if (exec.action === "exec" && exec.node_id !== payload.node_id) {
    problems.push("exec node_id does not match relay payload node");
  }
  for (const field of ["issued_at", "expires_at"]) {
    if (typeof exec[field] === "string"
        && Number.isNaN(Date.parse(exec[field]))) {
      problems.push(`exec field ${field} is not a time`);
    }
  }
  if (!Number.isInteger(exec.max_job_seconds)
      || exec.max_job_seconds < 1 || exec.max_job_seconds > 14400) {
    problems.push("exec max_job_seconds is not an integer in 1..14400");
  }
  if (!Number.isInteger(exec.max_concurrent)
      || exec.max_concurrent < 1 || exec.max_concurrent > 2) {
    problems.push("exec max_concurrent is not 1 or 2");
  }
  const absolute = (p) => typeof p === "string"
    && (pathMode === "posix" ? p.startsWith("/")
      : /^[a-z]:\//i.test(p) || p.startsWith("//"));
  if (typeof exec.cwd === "string" && !absolute(exec.cwd)) {
    problems.push("exec cwd is not an absolute path");
  }
  if (!Array.isArray(exec.entries)
      || exec.entries.length < 1 || exec.entries.length > 8) {
    problems.push("exec entries is not a list of 1..8 programs");
    return;
  }
  exec.entries.forEach((entry, i) => {
    const where = `exec entry ${i + 1}`;
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      problems.push(`${where} is not an object`);
      return;
    }
    if (!absolute(entry.program)) {
      problems.push(`${where} program is not an absolute path`);
    } else if (isShellProgram(entry.program)) {
      problems.push(`${where} program is a shell interpreter, refused in v1`);
    }
    if (!Array.isArray(entry.args)) {
      problems.push(`${where} args is not a list`);
    } else {
      entry.args.forEach((arg, j) => {
        const at = `${where} arg ${j + 1}`;
        if (typeof arg === "string") return;
        if (!arg || typeof arg !== "object" || Array.isArray(arg)
            || typeof arg.slot !== "string" || !arg.slot) {
          problems.push(`${at} is neither a literal nor a named slot`);
          return;
        }
        if (arg.kind === "enum") {
          if (!Array.isArray(arg.values) || !arg.values.length
              || arg.values.some((v) => typeof v !== "string")) {
            problems.push(`${at} enum slot has no string values`);
          }
        } else if (arg.kind === "int") {
          if (!Number.isInteger(arg.min) || !Number.isInteger(arg.max)
              || arg.min > arg.max) {
            problems.push(`${at} int slot bounds are not integers min<=max`);
          }
        } else if (arg.kind === "path") {
          if (!absolute(arg.under)) {
            problems.push(`${at} path slot under is not an absolute path`);
          }
        } else {
          problems.push(`${at} slot kind is not enum, int, or path`);
        }
      });
    }
    if (!Array.isArray(entry.env)
        || entry.env.some((name) => typeof name !== "string"
          || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(name))) {
      problems.push(`${where} env is not a list of variable names`);
    }
  });
  // summary cross-check: top-level exec (wire contract) or
  // proposal.exec must be the same scope as the canonical bytes.
  const summary = (payload.exec && typeof payload.exec === "object")
    ? payload.exec
    : (payload.proposal && typeof payload.proposal === "object"
        && payload.proposal.exec
        && typeof payload.proposal.exec === "object")
      ? payload.proposal.exec : null;
  if (summary) {
    const { kind: _kind, ...rest } = summary;
    const merged = exec.action === "exec"
      ? { action: "exec", node_id: exec.node_id, ...rest }
      : rest;
    if (canonicalExecBytes(merged, pathMode) !== payload.canonical_bytes) {
      problems.push("summary exec object disagrees with canonical bytes");
    }
  }
}

function fmtDuration(seconds) {
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  const parts = [];
  if (h) parts.push(`${h}h`);
  if (m) parts.push(`${m}m`);
  if (s || !parts.length) parts.push(`${s}s`);
  return `${parts.join(" ")} (${seconds}s)`;
}

// one argv-template element as oz reads it: literals exact, slots as
// typed placeholders naming every value the caller may substitute.
function execArgText(arg) {
  if (typeof arg === "string") return arg;
  if (arg.kind === "enum") {
    return `<${arg.slot}: enum ${arg.values.join("|")}>`;
  }
  if (arg.kind === "int") return `<${arg.slot}: int ${arg.min}..${arg.max}>`;
  if (arg.kind === "path") return `<${arg.slot}: path under ${arg.under}>`;
  return `<${arg.slot}: ${arg.kind}>`;
}

// exec (phase 3): rendered from the canonical bytes only, no
// narrowing in v1 (approve the exact allowlist or deny), red
// throughout because approving is code execution on the node.
function renderExecProposal(payload, exec, pathMode = "windows") {
  const interpreters = exec.entries.filter(
    (entry) => isInterpreterProgram(entry.program));
  const codeFlags = [];
  for (const entry of exec.entries) {
    for (const arg of entry.args) {
      if (typeof arg === "string"
          && ["-c", "-e", "--eval", "-Command"].includes(arg)) {
        codeFlags.push(`${programBasename(entry.program)} ${arg}`);
      }
    }
  }

  $("#proposal").innerHTML = `
    ${payload.answered ? `<div class="banner">this proposal already has an
      answer in the mailbox. answering again replaces it until the agent
      collects it; the agent burns the nonce on whatever it processes.</div>` : ""}
    <div class="banner red"><strong>exec: code execution.</strong>
      approving lets tacitus run exactly the program(s) below, with
      exactly this argv template, on ${esc(payload.node_id)}. this is
      not a file grant — read every program and argument before you
      tap anything.</div>
    ${interpreters.length ? `<div class="banner red">
      <strong>interpreter warning:</strong>
      ${interpreters.map((entry) =>
        `<span class="mono">${esc(programBasename(entry.program))}</span>`
      ).join(", ")} is an interpreter. a script-path argument is code
      execution of that script, and -c/-e-style arguments are arbitrary
      code inline. the literal arguments below are the whole scope —
      if a script path is named, approving runs whatever that script
      says at run time.</div>` : ""}
    ${codeFlags.length ? `<div class="banner red">
      <strong>inline-code flag in argv:</strong>
      ${codeFlags.map((f) => `<span class="mono">${esc(f)}</span>`).join(", ")}
      — the argument after it is code, visible in the template below.
      approve only if that code is exactly what you mean to run.</div>` : ""}
    <div class="banner red"><strong>not a sandbox.</strong> this is an
      allowlist boundary, not confinement: a running program can do
      anything the service account can do — read and write outside the
      cwd, use the network, spawn children. there is no filesystem or
      network confinement in v1. you are trusting these programs; the
      gate makes that trust explicit, narrow, mortal, and audited, it
      does not make an untrusted program safe.</div>
    ${consequenceHtml(payload, "exec", { nodeId: payload.node_id, fmtTime })}
    <div class="card danger-zone">
      <h2>exec proposal</h2>
      <dl class="scope">
        <dt>reason (tacitus, in chat first)</dt>
        <dd class="reason">${esc(exec.reason)}</dd>
        <dt>node</dt><dd class="mono">${esc(payload.node_id)}</dd>
        <dt>working directory (cwd, every job)</dt>
        <dd><div class="path">${esc(exec.cwd)}</div></dd>
        <dt>max job duration</dt>
        <dd>${esc(fmtDuration(exec.max_job_seconds))} per job
          (a started job runs to this cap even past grant expiry)</dd>
        <dt>max concurrent jobs</dt><dd>${esc(exec.max_concurrent)}</dd>
        <dt>grant expires (new jobs stop starting)</dt>
        <dd>${esc(fmtTime(exec.expires_at))}</dd>
        <dt>proposal expires (answer by)</dt>
        <dd>${esc(fmtTime(payload.expires_at))}
          · <span class="countdown" id="countdown"></span></dd>
        <dt>exec id</dt><dd class="mono">${esc(exec.id)}</dd>
        <dt>canonical hash</dt>
        <dd class="mono">${esc(payload.canonical_hash.slice(0, 16))}…</dd>
      </dl>
      ${exec.entries.map((entry, i) => `
      <h3>entry ${i + 1}: <span class="mono">${esc(programBasename(entry.program))}</span>${isInterpreterProgram(entry.program) ? " (interpreter)" : ""}</h3>
      <dl class="scope">
        <dt>program</dt>
        <dd><div class="path">${esc(entry.program)}</div></dd>
        <dt>argv template</dt>
        <dd><div class="path">${esc([entry.program,
          ...entry.args.map(execArgText)].join(" "))}</div>
          ${entry.args.length ? `<ol>${entry.args.map((arg) =>
            `<li class="mono">${esc(execArgText(arg))}${typeof arg === "string" ? " (literal)" : " (slot — caller picks within this)"}</li>`).join("")}</ol>`
            : "<p class=\"mut\">no arguments: the program runs bare.</p>"}</dd>
        <dt>env names inherited</dt>
        <dd class="mono">${entry.env.length
          ? entry.env.map(esc).join(", ")
          : "(none beyond the built-in set)"}</dd>
      </dl>`).join("")}
    </div>

    <div class="signing">you are signing <strong>exactly this exec
      allowlist</strong>: ${exec.entries.map((entry) =>
        `<span class="mono">${esc(programBasename(entry.program))}</span>`
      ).join(", ")} in <span class="path">${esc(exec.cwd)}</span>,
      up to ${esc(fmtDuration(exec.max_job_seconds))} per job,
      ${esc(exec.max_concurrent)} at a time, until
      ${esc(exec.expires_at)}. no narrowing for exec in v1: a different
      program, argument, or slot needs a fresh proposal.</div>
    <button id="approve-btn" class="danger">approve exec with passkey</button>

    <div class="card">
      <h2>deny</h2>
      <label for="denial-text">why (optional, signed with the denial)</label>
      <textarea id="denial-text" maxlength="512"
        placeholder="not now — ask after iop"></textarea>
      <button id="deny-btn" class="deny">deny with passkey</button>
      <p class="mut">a signed denial tells the agent no, in writing.
      silence also denies: the proposal expires on its own and nothing
      runs.</p>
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
    // button only ever signs the exact exec bytes that were
    // cross-checked and rendered, echoed back in the exec field.
    if (canonicalExecBytes(exec, pathMode) !== payload.canonical_bytes) {
      status("<strong>refusing to sign:</strong> exec bytes changed " +
        "under the page. nothing signed; reload the proposal.", "red");
      return;
    }
    $("#approve-btn").disabled = true;
    try {
      const challenge = await challengeFor(
        payload.canonical_bytes, nonce, payload.node_id);
      const cred = await signingAssertion(challenge);
      const { status: code } = await relayFetch(
        "/page/proposals/" + encodeURIComponent(payload.request_id) + "/response",
        { method: "POST", body: JSON.stringify({
          kind: "approval", request_id: payload.request_id,
          exec, assertion: assertionOf(cred),
        }) });
      if (code !== 200) throw new RelayRefusal(relayErrorHtml("proposal-answer", code));
      finish("<strong>exec signed and sent.</strong> the agent verifies " +
        "the signature and caps before exposing exactly these program " +
        "entries, or refuses loudly in its audit log. tacitus sees the " +
        "outcome via grant_status.");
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
      const cred = await signingAssertion(challenge);
      const { status: code } = await relayFetch(
        "/page/proposals/" + encodeURIComponent(payload.request_id) + "/response",
        { method: "POST", body: JSON.stringify({
          kind: "denial", request_id: payload.request_id,
          denial_text: text, assertion: assertionOf(cred),
        }) });
      if (code !== 200) throw new RelayRefusal(relayErrorHtml("proposal-answer", code));
      finish("<strong>denial signed and sent.</strong> nothing was " +
        "granted; no program can run under this proposal.");
    } catch (err) {
      status(ceremonyError(err), "red");
      $("#deny-btn").disabled = false;
    }
  });
}

// ssh (phase 3.5): rendered from the canonical bytes only, no
// narrowing (approve the exact key/user/ttl or deny), red
// throughout because approving is a full shell as oz. the card
// html is the pure builder in ssh-card.js (node-tested wording);
// this binds countdown + sign/deny like exec.
function renderSshProposal(payload, ssh, pathMode = "windows", fingerprint) {
  $("#proposal").innerHTML = sshCardHtml(ssh, {
    payload,
    nodeId: payload.node_id,
    proposalExpiresAt: payload.expires_at,
    canonicalHash: payload.canonical_hash,
    answered: payload.answered,
    fingerprint,
    fmtTime,
  });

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
    // button only ever signs bytes whose action is "ssh", only the
    // exact bytes that were cross-checked and rendered, and the
    // posted ssh object is the one parsed from those canonical
    // bytes — never the relay summary.
    if (ssh.action !== "ssh"
        || canonicalSshBytes(ssh, pathMode) !== payload.canonical_bytes) {
      status("<strong>refusing to sign:</strong> ssh bytes changed " +
        "under the page. nothing signed; reload the proposal.", "red");
      return;
    }
    $("#approve-btn").disabled = true;
    try {
      const challenge = await challengeFor(
        payload.canonical_bytes, nonce, payload.node_id);
      const cred = await signingAssertion(challenge);
      const { status: code } = await relayFetch(
        "/page/proposals/" + encodeURIComponent(payload.request_id) + "/response",
        { method: "POST", body: JSON.stringify({
          kind: "approval", request_id: payload.request_id,
          ssh, assertion: assertionOf(cred),
        }) });
      if (code !== 200) throw new RelayRefusal(relayErrorHtml("proposal-answer", code));
      finish("<strong>ssh signed and sent.</strong> the agent verifies " +
        "the signature and caps before authorizing exactly this key " +
        "until " + esc(ssh.expires_at) + ", or refuses loudly in its " +
        "audit log. tacitus sees the outcome via grant_status.");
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
      const cred = await signingAssertion(challenge);
      const { status: code } = await relayFetch(
        "/page/proposals/" + encodeURIComponent(payload.request_id) + "/response",
        { method: "POST", body: JSON.stringify({
          kind: "denial", request_id: payload.request_id,
          denial_text: text, assertion: assertionOf(cred),
        }) });
      if (code !== 200) throw new RelayRefusal(relayErrorHtml("proposal-answer", code));
      finish("<strong>denial signed and sent.</strong> nothing was " +
        "granted; no key is authorized and no shell opens.");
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
    ${consequenceHtml(payload, "grant", { nodeId: payload.node_id, fmtTime })}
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
      const cred = await signingAssertion(challenge);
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
      const cred = await signingAssertion(challenge);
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
    ${consequenceHtml(payload, "enroll", { nodeId: payload.node_id, fmtTime })}
    <div class="card">
      <h2>enroll local-agent approver “${esc(payload.key_name)}”</h2>
      <p><strong>this is the proposal-signing registry</strong>
      (approvers.json on the laptop), not the approve login
      passkey. the key created here is the one that can sign
      grant/update/exec/ssh proposals; a login passkey saved
      through deck cards cannot.</p>
      <dl class="scope">
        <dt>node</dt><dd class="mono">${esc(payload.node_id)}</dd>
        <dt>ceremony expires</dt><dd>${esc(fmtTime(payload.expires_at))}
          · <span class="countdown" id="countdown"></span></dd>
      </dl>
      <p>type the one-time code from the elevated local cli. the page checks
      it against the ceremony hash before your phone creates anything, then
      registers the passkey and proves it with a test signature.</p>
      <p class="mut">${esc(DEVICE_BOUND_NOTE)} for signing, that
      means: create this approver on the phone (or in a synced
      authenticator) if the phone is what signs proposals.</p>
      <label for="enroll-code">one-time code</label>
      <input id="enroll-code" type="text" autocomplete="off"
        autocapitalize="none" spellcheck="false" placeholder="xxxxx-xxxxx"
        value="${esc(prefilledCode)}">
      <button id="enroll-btn" class="primary">create approver passkey</button>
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
      status("creating local-agent approver passkey — approve " +
        "in your authenticator (Bitwarden / phone)…");
      const cred = await navigator.credentials.create({ publicKey: {
        rp: { id: RP_ID,
              name: "local-agent approver (proposal signing)" },
        user: {
          id: b64urlDecode(payload.user_id_b64url),
          name: payload.user_name,
          displayName: payload.user_name + " (local-agent approver)",
        },
        // never re-create an already-enrolled approver
        // credential; absent on old agents, then no constraint.
        excludeCredentials:
          approverCredentialDescriptors(payload, b64urlDecode)
          || undefined,
        challenge: b64urlDecode(payload.attest_challenge_b64url),
        pubKeyCredParams: [
          { type: "public-key", alg: -7 },
          { type: "public-key", alg: -8 },
          { type: "public-key", alg: -257 },
        ],
        authenticatorSelection: {
          // residentKey required (oz dec 20 shared-auth shape).
          // discoverable is not synced: backup eligibility stays
          // the authenticator's choice, and no
          // authenticatorAttachment restriction is added or
          // removed here — a synced authenticator approver was
          // already allowed, a platform one stays allowed, UV
          // required and the narrow approve rp are unchanged.
          // see the audit in assets/registries.js.
          userVerification: "required", residentKey: "required",
        },
        attestation: "none",
        timeout: 120000,
      } });
      if (!cred) throw new Error("no credential returned");
      status("passkey created — now the test signature…");
      const test = await getAssertion(
        b64urlDecode(payload.test_challenge_b64url),
        [{ type: "public-key", id: cred.rawId,
           transports: [...PASSKEY_TRANSPORTS] }]);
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
      status("<strong>approver created and test-signed.</strong> " +
        "the key cannot approve anything yet: go to the elevated " +
        "cli on the laptop and confirm the fingerprint it shows " +
        "for “" + esc(payload.key_name) + "” — only then does it " +
        "enter approvers.json and become able to sign proposals. " +
        "if that fingerprint is not this ceremony, cancel " +
        "enrollment there instead.", "ok");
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
// (`local-agent approve notify-code`) — or, since dec 17, a
// registered approve login passkey assertion (relay-verified, purpose
// subscribe) — so the relay only rings devices oz enrolled. the
// code path stays. every failure here leaves the approval flow
// untouched — worst case tacitus keeps sending links in chat.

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
  const passkeyBtn = $("#notify-passkey-btn");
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
    btn.disabled = true; passkeyBtn.disabled = true; input.disabled = true;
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
    btn.disabled = true; passkeyBtn.disabled = true; input.disabled = true;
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
      btn.disabled = true; passkeyBtn.disabled = true; input.disabled = true;
      say("<strong>notifications not available yet.</strong> the relay " +
        "sent a malformed push key. tell tacitus; approving proposals " +
        "is unaffected.", "red");
      return;
    }
    if (fetched.errorStatus && fetched.errorStatus !== 0) {
      // relay push slice not landed (404) or relay error: say so and
      // stop, rather than letting oz burn a code on a dead endpoint.
      btn.disabled = true; passkeyBtn.disabled = true; input.disabled = true;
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

  // shared tail: permission -> push subscription -> relay post.
  // authorizeFields is {code} or {assertion} (passkey, dec 17);
  // the relay accepts either, code path unchanged.
  async function enableNotifications(authorizeFields) {
    btn.disabled = true;
    passkeyBtn.disabled = true;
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
          ...authorizeFields,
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
      passkeyBtn.disabled = false;
    }
  }

  btn.addEventListener("click", async () => {
    const code = normalizeNotifyCode(input.value);
    if (!code) {
      say("enter the one-time code from " +
        "<code>local-agent approve notify-code</code> first — or " +
        "use “enable with approve login passkey” if one is " +
        "registered.", "red");
      return;
    }
    await enableNotifications({ code });
  });

  // passkey alternative: relay challenge (purpose subscribe) ->
  // credentials.get -> assertion rides the subscribe post instead
  // of a code. only works once an approve login passkey is registered
  // (deck settings, after a passcode login); every failure says
  // the code flow below still works.
  passkeyBtn.addEventListener("click", async () => {
    if (!window.PublicKeyCredential) {
      say("<strong>no passkey support in this browser.</strong> " +
        "the one-time code below still works.", "red");
      return;
    }
    passkeyBtn.disabled = true;
    try {
      let resp;
      try {
        resp = await fetch(
          "https://mcp.casuconsulto.click/deck-cards/v1" +
          "/passkey/challenge", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ purpose: "subscribe" }),
          });
      } catch {
        resp = null;
      }
      const body = resp ? await resp.json().catch(() => null) : null;
      if (!resp || resp.status !== 200 || !body || !body.challenge) {
        say("<strong>passkey notifications unavailable</strong> " +
          "(relay challenge failed). the one-time code below " +
          "still works.", "red");
        return;
      }
      if (!body.registered) {
        say("<strong>no approve login passkey registered " +
          "yet.</strong> in deck cards above, tap register an " +
          "approve login passkey and enter the passcode once, " +
          "then this button works. (the local-agent approver " +
          "key does not work here — different registry.) the " +
          "one-time code below works now.", "red");
        return;
      }
      const cred = await navigator.credentials.get({
        publicKey: passkeyLoginOptions(body),
      });
      if (!cred) throw new Error("no credential returned");
      await enableNotifications({
        assertion: buildPasskeyAssertion(cred),
      });
    } catch (err) {
      say("<strong>passkey didn't complete</strong> (" +
        esc((err && err.message) || err) + "). the one-time " +
        "code below still works.", "red");
    } finally {
      passkeyBtn.disabled = false;
    }
  });
}

// --- proposal queue + cap override (dec 23 2026) -------------------------
//
// deliberate process, no shortcuts: oz picks one specific queued
// ssh proposal, reads the concurrent-full-shells warning, chooses
// max_live_ssh (2..256) and a duration (<=4h), ticks the
// understanding box, and only then does the sign button enable.
// the signed canonical cap_override posts to the relay's
// cap-override mailbox like revoke-all (a queued proposal has no
// nonce of its own); admission is not approval.

function bindQueueOverride(state, onSent) {
  const btn = $("#queue-override-btn");
  if (!btn) return; // nothing queued to admit; view is read-only
  const summary = $("#queue-override-summary");
  const understand = $("#queue-understand");
  const selected = () =>
    document.querySelector('input[name="queue-admit"]:checked');
  const refresh = () => {
    const pick = selected();
    const max = Number($("#queue-max-live").value);
    const secs = Number($("#queue-duration").value);
    btn.disabled = !(pick && understand.checked);
    summary.innerHTML = pick
      ? `you are signing <strong>exactly this cap override</strong>: ` +
        `admit queued ssh proposal <span class="mono">${esc(pick.value)}</span> ` +
        `to signable on <span class="mono">${esc(state.nodeId)}</span>, ` +
        `raise the cap to ${max} live ssh grants for ` +
        `${secs >= 3600 ? `${secs / 3600}h` : `${secs / 60}m`}, then ` +
        `back to 1. admission is not approval — no shell opens from ` +
        `this signature alone.`
      : "pick a queued ssh proposal above; the exact override you " +
        "sign will be spelled out here first.";
  };
  for (const el of document.querySelectorAll(
      'input[name="queue-admit"], #queue-max-live, #queue-duration, ' +
      "#queue-understand")) {
    el.addEventListener("change", refresh);
  }
  refresh();

  btn.addEventListener("click", async () => {
    const pick = selected();
    if (!pick || !understand.checked) return;
    // the admitted id must still be a queued ssh proposal in the
    // state oz read — never a value the dom invented.
    if (!state.queued.some((e) => e.id === pick.value && e.kind === "ssh")) {
      status("<strong>refusing to sign:</strong> that proposal is not " +
        "a queued ssh proposal in the queue state shown. nothing " +
        "signed; reload the queue.", "red");
      return;
    }
    btn.disabled = true;
    try {
      const now = new Date();
      const stamp = rfc3339(now).replace(/[-:]/g, "").replace("T", "-")
        .replace("Z", "");
      const rand = [...crypto.getRandomValues(new Uint8Array(3))]
        .map((b) => b.toString(16).padStart(2, "0")).join("");
      const override = buildCapOverride({
        admitRequestId: pick.value,
        nodeId: state.nodeId,
        maxLiveSsh: Number($("#queue-max-live").value),
        durationSeconds: Number($("#queue-duration").value),
        id: `override-${stamp}-${rand}`,
        now,
      });
      const problems = validateCapOverrideFields(override, state.nodeId);
      if (problems.length) {
        throw new Error("cap override refused page-side: "
          + problems.join("; "));
      }
      const canonical = canonicalCapOverrideBytes(override);
      // posted object is parsed back from the canonical bytes, so
      // what oz signed and what the relay carries cannot drift.
      const capOverride = JSON.parse(canonical);
      const nonce = crypto.getRandomValues(new Uint8Array(16));
      const challenge = await challengeFor(canonical, nonce, state.nodeId);
      const cred = await signingAssertion(challenge);
      const { status: httpCode } = await relayFetch("/page/cap-overrides", {
        method: "POST",
        body: JSON.stringify({
          node_id: state.nodeId,
          message: {
            kind: "cap_override", cap_override: capOverride,
            nonce: b64urlEncode(nonce), assertion: assertionOf(cred),
          },
        }),
      });
      if (httpCode !== 200) {
        throw new RelayRefusal(relayErrorHtml("cap-override", httpCode));
      }
      rememberNode(state.nodeId);
      onSent(override);
    } catch (err) {
      status(ceremonyError(err), "red");
      refresh();
    }
  });
}

// bare-page queue view: the queue for a saved/param node loads
// on its own (a read), and the section opens when a
// blocked-on-cap head needs oz; signing an override stays
// oz-initiated only, from this view. queue state is fetched by
// node id; a relay/agent without the queue surface answers 404
// and the view says so plainly.
function initQueueHome(params, savedNode) {
  const open = params.has("queue");
  $("#queue-home").innerHTML = expandableHtml({
    heading: "live grants, signable + queued proposals, cap override",
    esc,
    open,
    className: "queue-section",
    bodyHtml: `
      <p>proposals queue fifo; up to max_signable (default 64) are
      signable at once, each with its own signing page. load a node's
      queue to see live ssh grants, every signable proposal, and what
      is queued or blocked behind them — and, only if you choose,
      sign a cap override admitting one specific queued ssh proposal.
      admission is not approval.</p>
      <label for="queue-node">node id</label>
      <input id="queue-node" type="text" autocomplete="off"
             autocapitalize="none" spellcheck="false"
             placeholder="node name">
      <button id="queue-load-btn" class="primary">load proposal queue</button>
      <div id="queue-home-result"></div>`,
  });
  const nodeInput = $("#queue-node");
  const queueParam = params.get("queue");
  nodeInput.value = (queueParam && queueParam !== "1" ? queueParam : "")
    || params.get("node") || savedNode || "";

  const load = async () => {
    const nodeId = nodeInput.value.trim();
    const result = $("#queue-home-result");
    if (!nodeId) {
      result.innerHTML = `<div class="banner red">enter the node id first.</div>`;
      return;
    }
    $("#queue-load-btn").disabled = true;
    result.innerHTML = `<p class="mut">loading queue for
      <span class="mono">${esc(nodeId)}</span>…</p>`;
    try {
      const { status: httpCode, body } = await relayFetch(
        "/page/queue/" + encodeURIComponent(nodeId));
      if (httpCode !== 200 || !body) {
        result.innerHTML = `<div class="banner red">${
          relayErrorHtml("queue-load", httpCode === 200 ? 502 : httpCode)}</div>`;
        return;
      }
      const state = normalizeQueueState(body);
      if (!state) {
        result.innerHTML = queueUnavailableHtml(
          "relay answered without queue fields");
        return;
      }
      if (state.nodeId && state.nodeId !== nodeId) {
        result.innerHTML = queueUnavailableHtml(
          "queue state names a different node than requested");
        return;
      }
      state.nodeId = nodeId;
      proposalApproverDescriptors =
        approverCredentialDescriptors(body, b64urlDecode);
      rememberNode(nodeId);
      // a blocked-on-cap head is the one state that needs oz:
      // open the home section around it instead of leaving the
      // override behind a collapsed heading (dec 24).
      if (hasBlockedOnCap(state)) {
        const outer = $("#queue-home details");
        if (outer) outer.open = true;
      }
      result.innerHTML = queueSectionHtml(state, { fmtTime, open: true });
      bindQueueOverride(state, (override) => {
        status("<strong>cap override signed and sent</strong> for node " +
          esc(nodeId) + ": admit <span class=\"mono\">" +
          esc(override.admit_request_id) + "</span>, cap " +
          override.max_live_ssh + " until " + esc(override.expires_at) +
          ". admission is not approval — the admitted proposal still " +
          "needs its own passkey signature. the agent picks the " +
          "override up on its next poll cycle.", "ok");
        load();
      });
    } finally {
      $("#queue-load-btn").disabled = false;
    }
  };
  $("#queue-load-btn").addEventListener("click", load);
  // a saved/param node loads without a manual click (dec 24:
  // blocked-on-cap ssh existed and the override was unreachable
  // behind expand + load + pick). the section itself only opens
  // for ?queue or a blocked-on-cap head, per load() above.
  if (nodeInput.value) load();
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
  initQueueHome(params, saved);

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
