// proposal queue + cap override (oz ruling dec 23 2026;
// local-agent SPEC.md "proposal queue + cap override"): pure
// normalization + html builder, no dom, no fetch — app.js binds
// the controls and signs, node tests pin the shape and wording.
//
// wire contract (agent/relay slices serve this; the page is
// tolerant of aliases and of absence — an old agent payload with
// no queue fields renders exactly as before, no queue section):
//
//   queue state rides either inside a proposal payload (the relay
//   passes agent payloads through unchanged) or from
//   GET /page/queue/<node_id> on the bare page:
//
//     { node_id,
//       queue: {
//         max_live_ssh: 1,                  // current cap
//         max_signable: 64,                 // signable cap (1..256,
//                                           // default 64; oz dec 30)
//         live_ssh_grants: [{ id, purpose|reason, fingerprint,
//                             expires_at, user }],
//         signables: [{ request_id|id, kind, purpose|reason,
//                       expires_at, fingerprint, identity }],
//                                           // every proposal
//                                           // signable right now,
//                                           // each its own
//                                           // request_id/nonce
//         signable: { ... } | null,         // compat: first of
//                                           // signables (an old
//                                           // agent sending only
//                                           // this reads as a
//                                           // one-entry list)
//         queued: [{ request_id|id, kind, purpose|reason,
//                    position, queue_state|status, blocked_reason,
//                    blocked_by: { request_id, kind, purpose,
//                      expires_at } | null,  // the named blocker:
//                      // signable proposal ahead, or live grant /
//                      // cooldown holding the cap (oz dec 24)
//                    expires_at, fingerprint }],
//         cap_override: { max_live_ssh, expires_at,
//                         admit_request_id } | null } }
//
//   the signed override posts like revoke-all (a page-generated
//   signed message in its own relay mailbox, because a queued
//   proposal has no nonce/challenge of its own):
//
//     POST /page/cap-overrides
//     { node_id, message: { kind: "cap_override",
//         cap_override: { action: "cap_override",
//           admit_request_id, expires_at, id, issued_at,
//           max_live_ssh, node_id },   // canonical, alphabetical
//         nonce: <b64url>, assertion } }
//
// admission is not approval, and the copy says so plainly: the
// override only makes the named queued ssh proposal signable
// despite the cap. it grants no shell by itself; the proposal
// still needs its own passkey signature over its exact scope.
import {
  CAP_OVERRIDE_MIN_LIVE_SSH, CAP_OVERRIDE_MAX_LIVE_SSH,
  CAP_OVERRIDE_MAX_SECONDS, rfc3339,
} from "./canonical.js";
import { expandableHtml } from "./ui-patterns.js";
import {
  normalizeConsequence, normalizeAskCount, consequenceBlockHtml,
  askCountBadgeHtml,
} from "./consequence.js";

const esc = (s) => String(s).replace(/[&<>"']/g,
  (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

const isObj = (v) => !!v && typeof v === "object" && !Array.isArray(v);
const firstStr = (...vals) => {
  for (const v of vals) if (typeof v === "string" && v) return v;
  return "";
};
const firstArr = (...vals) => {
  for (const v of vals) if (Array.isArray(v)) return v;
  return null;
};

// one live ssh grant: purpose, fingerprint, expiry are the fields
// oz reads before raising the cap (spec visibility rule).
function normalizeLiveGrant(g) {
  if (!isObj(g)) return null;
  const grant = {
    id: firstStr(g.id, g.grant_id, g.request_id),
    purpose: firstStr(g.purpose, g.reason),
    fingerprint: firstStr(g.fingerprint, g.key_fingerprint),
    expiresAt: firstStr(g.expires_at, g.expiry, g.key_expires_at),
    user: firstStr(g.user),
  };
  return grant.id || grant.purpose || grant.fingerprint ? grant : null;
}

// the named blocker of a queued proposal (oz dec 24): the
// signable proposal ahead of it, or the live grant / cooldown
// holding the ssh cap. null when the agent names none.
export function normalizeBlockedBy(raw) {
  if (!isObj(raw)) return null;
  const blockedBy = {
    id: firstStr(raw.request_id, raw.id, raw.grant_id),
    kind: firstStr(raw.kind, raw.action),
    purpose: firstStr(raw.purpose, raw.reason),
    expiresAt: firstStr(raw.expires_at, raw.expiry),
  };
  return blockedBy.id || blockedBy.purpose ? blockedBy : null;
}

// "blocked by ssh pentest session (req-live-1) until <expiry>" —
// plain words naming exactly what the proposal waits on.
export function blockedByText(blockedBy, fmtTime) {
  if (!blockedBy) return "";
  const fmt = fmtTime || ((rfc) => rfc);
  const what = [blockedBy.kind, blockedBy.purpose]
    .filter(Boolean).join(" ");
  return `blocked by ${what || "another proposal"}${
    blockedBy.id ? ` (${blockedBy.id})` : ""}${
    blockedBy.expiresAt ? ` until ${fmt(blockedBy.expiresAt)}` : ""}`;
}

function normalizeProposalEntry(e, fallbackPosition) {
  if (!isObj(e)) return null;
  const id = firstStr(e.request_id, e.id, e.proposal_id);
  if (!id) return null;
  return {
    id,
    kind: firstStr(e.kind, e.action) || "grant",
    purpose: firstStr(e.purpose, e.reason),
    fingerprint: firstStr(e.fingerprint, e.key_fingerprint),
    expiresAt: firstStr(e.expires_at, e.expiry),
    position: Number.isInteger(e.position) && e.position > 0
      ? e.position
      : Number.isInteger(e.queue_position) && e.queue_position > 0
        ? e.queue_position : fallbackPosition,
    status: firstStr(e.status, e.state, e.queue_state),
    agentBlockedReason: firstStr(
      e.blocked_reason, e.blocked_on, e.waiting_reason),
    blockedReason: "",
    blockedBy: normalizeBlockedBy(e.blocked_by),
    // asked-again identity (approval-card-identity): the entry's
    // identity object (ask_count/last_asked_at/dedupe_key/
    // coalesced_into, consequence.js precedence), null on a
    // first ask.
    ask: normalizeAskCount(e),
    // consequence (approval-card-identity): normalized per kind;
    // the queue list renders it only when the relay supplied it
    // (source "relay") -- a templated fallback per entry would
    // bury the list, and the proposal page carries the full
    // block either way.
    consequence: normalizeConsequence(
      e, firstStr(e.kind, e.action) || "grant"),
  };
}

// the blocked-on-cap head: position 1, kind ssh, and blocked on
// the cap by any of the agent's signals — status token,
// blocked_reason token (oz dec 24: a payload can carry
// blocked_reason "blocked-on-cap" at position 1 with no status
// at all, and that alone is the blocked state), or derivation
// (nothing signable and live grants at the cap). this one entry
// is what the override preselects and what opens the section;
// anything behind it is fifo, not cap-blocked head.
const isCapToken = (v) => ["blocked_on_cap", "blocked_cap",
  "cap_blocked"].includes(
  String(v || "").toLowerCase().replaceAll("-", "_"));
export function isBlockedOnCapEntry(entry, state) {
  if (!entry || entry.position !== 1 || entry.kind !== "ssh") {
    return false;
  }
  if (isCapToken(entry.status) || isCapToken(entry.agentBlockedReason)
      || isCapToken(entry.blockedReason)) return true;
  return !!state && !(state.signables || []).length
    && state.liveSshGrants.length >= state.maxLiveSsh;
}
export function blockedOnCapHead(state) {
  if (!state || !Array.isArray(state.queued)) return null;
  return state.queued.find((e) => isBlockedOnCapEntry(e, state)) || null;
}
export function hasBlockedOnCap(state) {
  return blockedOnCapHead(state) !== null;
}

// why a queued entry is not signable, in plain words. a named
// blocker (blocked_by, oz dec 24) always renders — "blocked by
// <kind> <purpose> (<request_id>) until <expiry>" — ahead of any
// generic fifo/cap derivation; a meaningful agent reason rides
// in front of it, a bare token reason ("blocked-on-cap",
// "queued-ahead") does not. otherwise an explicit agent reason
// wins verbatim, else derive from the fifo/cap rules so the view
// never shows a bare position with no explanation.
const GENERIC_REASONS = new Set([
  "blocked-on-cap", "blocked_on_cap", "blocked", "queued-ahead",
  "queued_ahead", "queued", "waiting",
]);
export function blockedReasonFor(entry, state, fmtTime) {
  const reason = entry.agentBlockedReason || entry.blockedReason || "";
  const naming = blockedByText(entry.blockedBy, fmtTime);
  if (naming) {
    return reason && !GENERIC_REASONS.has(reason.toLowerCase())
      ? `${reason} — ${naming}` : naming;
  }
  if (reason && !GENERIC_REASONS.has(reason.toLowerCase())) {
    return reason;
  }
  // cap-blocked by status token, by blocked_reason token at
  // position 1 (status absent, oz dec 24), or by derivation.
  // counts only when they corroborate: an agent token with the
  // live list under the cap (cooldown, unlisted holder) must not
  // render "0 live grants at a cap of 1" as if that explained it.
  if (isCapToken(entry.status) || isBlockedOnCapEntry(entry, state)) {
    return state.liveSshGrants.length >= state.maxLiveSsh
      ? `blocked on the ssh cap: ${state.liveSshGrants.length} live `
        + `ssh grant${state.liveSshGrants.length === 1 ? "" : "s"} at a `
        + `cap of ${state.maxLiveSsh}`
      : "blocked on the ssh cap";
  }
  const signableCount = (state.signables || []).length;
  if (signableCount === 1) {
    return "waiting fifo behind the signable proposal";
  }
  if (signableCount > 1) {
    return `waiting fifo behind ${signableCount} signable proposals`;
  }
  if (entry.position > 1) {
    return `waiting fifo behind #${entry.position - 1}`;
  }
  return "waiting to become signable";
}

// plain-words state of one queued proposal payload, for the
// proposal-page banner: queue state + position, the agent's
// reason when it says more than the state token, and the named
// blocker (oz dec 24 — never a bare "blocked-on-cap" with no
// word of what holds it). blocker/position fall back to this
// proposal's entry in the embedded queue snapshot.
export function queuedProposalText(body, fmtTime) {
  if (!isObj(body)) return "queued";
  const queued = isObj(body.queue) && Array.isArray(body.queue.queued)
    ? body.queue.queued : [];
  const entry = queued.find((e) => isObj(e)
    && firstStr(e.request_id, e.id) === body.request_id) || {};
  const state = firstStr(body.queue_state, body.status,
    entry.queue_state, entry.status) || "queued";
  const position = [body.queue_position, body.position,
    entry.position, entry.queue_position]
    .find((p) => Number.isInteger(p) && p > 0);
  const reason = firstStr(body.blocked_reason, entry.blocked_reason);
  const naming = blockedByText(
    normalizeBlockedBy(body.blocked_by)
      || normalizeBlockedBy(entry.blocked_by), fmtTime);
  const parts = [`${state}${position ? ` at position ${position}` : ""}`];
  if (reason && !GENERIC_REASONS.has(reason.toLowerCase())
      && reason !== state) parts.push(reason);
  if (naming) parts.push(naming);
  return parts.join(" — ");
}

// a queued/blocked proposal payload carries no canonical bytes,
// nonce, or challenge — it is not signable yet (agent mints those
// on promotion). page must render queue state, never run signing
// cross-checks against absent bytes (dec 24: blocked-on-cap ssh
// rendered "canonical bytes do not parse").
export function isQueuedProposal(payload) {
  if (!isObj(payload)) return false;
  if (payload.signable === false) return true;
  const status = firstStr(payload.status, payload.queue_state)
    .toLowerCase();
  return status === "blocked" || status === "queued"
    || status === "blocked-on-cap" || status === "blocked_on_cap";
}

// the payload whose identity/consequence/ask_count describe
// the cap override itself: a bare queue payload, or one
// explicitly kinded cap_override. a proposal payload embedding
// queue state carries its own kind's identity — not the
// override's.
function overrideIdentityPayload(payload) {
  const kind = firstStr(payload.kind, payload.action).toLowerCase();
  return !kind || kind === "cap_override" || kind === "cap-override"
    ? payload : null;
}

// normalize queue state out of a relay payload. returns null when
// the payload carries no queue fields at all (old agent): callers
// render nothing extra in that case. a queue object that is
// present but empty still normalizes (empty lists, cap 1) so the
// bare-page queue view can say "nothing queued" honestly.
export function normalizeQueueState(payload) {
  if (!isObj(payload)) return null;
  const q = isObj(payload.queue) ? payload.queue : payload;
  const liveRaw = firstArr(q.live_ssh_grants, q.live_grants,
    q.ssh_grants, payload.live_ssh_grants);
  const queuedRaw = firstArr(q.queued, q.queued_proposals,
    q.queue, payload.queued_proposals);
  const signableRaw = isObj(q.signable) ? q.signable
    : isObj(q.signable_proposal) ? q.signable_proposal
    : isObj(q.active) ? q.active
    : isObj(payload.signable_proposal) ? payload.signable_proposal
    : null;
  // multiple signable (oz dec 30): signables[] is the list, each
  // entry its own request_id/nonce; signable is the compat first
  // entry. A list, when present, wins over a stale single; an
  // old agent sending only signable reads as a one-entry list.
  // Duplicate ids keep the first (promotion order).
  const signablesRaw = firstArr(q.signables, payload.signables);
  const signables = [];
  const seenSignable = new Set();
  for (const raw of signablesRaw || (signableRaw ? [signableRaw] : [])) {
    const entry = normalizeProposalEntry(raw, 0);
    if (!entry || seenSignable.has(entry.id)) continue;
    seenSignable.add(entry.id);
    signables.push(entry);
  }
  const hasQueue = isObj(payload.queue) || liveRaw !== null
    || queuedRaw !== null || signableRaw !== null
    || signablesRaw !== null
    || q.max_live_ssh !== undefined || q.cap !== undefined
    || q.max_signable !== undefined
    || isObj(q.cap_override);
  if (!hasQueue) return null;

  const maxLiveSsh = Number.isInteger(q.max_live_ssh) && q.max_live_ssh > 0
    ? q.max_live_ssh
    : Number.isInteger(q.cap) && q.cap > 0 ? q.cap : 1;
  // max_signable: 1..256, default 64 when absent/out of range
  // (the settings default the agent polls).
  const maxSignable = Number.isInteger(q.max_signable)
    && q.max_signable >= 1 && q.max_signable <= 256
    ? q.max_signable : 64;
  const state = {
    nodeId: firstStr(q.node_id, payload.node_id),
    maxLiveSsh,
    maxSignable,
    liveSshGrants: (liveRaw || []).map(normalizeLiveGrant).filter(Boolean),
    signables,
    signable: signables[0] || null,
    queued: (queuedRaw || [])
      .map((e, i) => normalizeProposalEntry(e, i + 1))
      .filter(Boolean)
      .sort((a, b) => a.position - b.position),
    capOverride: isObj(q.cap_override) ? {
      maxLiveSsh: Number.isInteger(q.cap_override.max_live_ssh)
        ? q.cap_override.max_live_ssh : null,
      expiresAt: firstStr(q.cap_override.expires_at),
      admitRequestId: firstStr(q.cap_override.admit_request_id),
    } : null,
    // cap-override consequence + asked-again identity
    // (approval-card-identity). a relay identity/consequence/
    // ask_count on the payload is the override's only when the
    // payload is not itself a proposal of another kind —
    // embedded in an ssh proposal payload, those fields belong
    // to that proposal's card, and the override renders its
    // client template.
    consequence: normalizeConsequence(
      overrideIdentityPayload(payload), "cap-override",
      { nodeId: firstStr(q.node_id, payload.node_id) }),
    ask: normalizeAskCount(overrideIdentityPayload(payload)),
  };
  for (const entry of state.queued) {
    entry.blockedReason = blockedReasonFor(entry, state);
  }
  return state;
}

// duration choices for the override window, all within the 4h
// hard cap. seconds are what expires_at - issued_at encodes.
export const CAP_OVERRIDE_DURATIONS = [
  { seconds: 1800, label: "30 minutes" },
  { seconds: 3600, label: "1 hour" },
  { seconds: 7200, label: "2 hours" },
  { seconds: CAP_OVERRIDE_MAX_SECONDS, label: "4 hours (max)" },
];

// build the exact object oz signs. id/now are injected so tests
// pin the bytes; app.js passes a fresh random id and the clock.
export function buildCapOverride({
  admitRequestId, nodeId, maxLiveSsh, durationSeconds, id, now,
}) {
  const issued = now instanceof Date ? now : new Date(now);
  return {
    action: "cap_override",
    admit_request_id: admitRequestId,
    expires_at: rfc3339(new Date(issued.getTime() + durationSeconds * 1000)),
    id,
    issued_at: rfc3339(issued),
    max_live_ssh: maxLiveSsh,
    node_id: nodeId,
  };
}

function liveGrantHtml(grant, fmtTime) {
  return `<li class="queue-entry">
    <span class="queue-entry-title">${esc(grant.purpose || "(no purpose recorded)")}</span>
    ${grant.fingerprint
      ? `<span class="mono hash-full">${esc(grant.fingerprint)}</span>` : ""}
    <span class="mut">${grant.user ? `user ${esc(grant.user)} · ` : ""}${
      grant.expiresAt ? `expires ${esc(fmtTime(grant.expiresAt))}` : "expiry unknown"}${
      grant.id ? ` · <span class="mono">${esc(grant.id)}</span>` : ""}</span>
  </li>`;
}

function proposalEntryHtml(entry, fmtTime, extra = "", opts = {}) {
  const askBadge = askCountBadgeHtml(entry.ask, { fmtTime });
  // relay-supplied consequence line (approval-card-identity):
  // the composed line when sent, else the yes sentence. A
  // client-templated fallback stays off the list (see
  // normalizeProposalEntry); the proposal page shows the full
  // yes/no/expiry/scope block.
  const consequence = entry.consequence
    && entry.consequence.source === "relay"
    ? entry.consequence.line || entry.consequence.yes : "";
  return `<li class="queue-entry">
    <span class="queue-entry-title"><span class="chip">${esc(entry.kind)}</span>${
      esc(entry.purpose || entry.id)}</span>
    ${askBadge ? `<span>${askBadge}</span>` : ""}
    <span class="mut mono">${esc(entry.id)}</span>
    ${entry.fingerprint
      ? `<span class="mono hash-full">${esc(entry.fingerprint)}</span>` : ""}
    ${entry.expiresAt
      ? `<span class="mut">expires ${esc(fmtTime(entry.expiresAt))}</span>` : ""}
    ${consequence
      ? `<span class="mut">${esc(consequence)}</span>` : ""}
    ${opts.signableLink
      ? `<a href="/?request=${encodeURIComponent(entry.id)}">open signable proposal</a>`
      : ""}
    ${extra}
  </li>`;
}

// the queue view: an expandable section (interface pattern —
// more than 2-3 items, heading click expands) showing live ssh
// grants, every signable proposal (each linked to its own
// signing page; oz dec 30 multiple signable), queued proposals
// with position
// + blocked reason, and the deliberate cap-override process.
// opts: {fmtTime, open}. control ids are queue-* prefixed; app.js
// binds them after inserting this html. a blocked-on-cap head
// opens the section and is preselected for the override (oz
// dec 24: the override was unreachable behind a collapsed,
// unloaded, unpicked queue) — preselection only; the understand
// checkbox stays unticked and the sign button stays disabled
// until oz ticks it.
export function queueSectionHtml(state, opts = {}) {
  const fmtTime = opts.fmtTime || ((rfc) => rfc);
  const queuedSsh = state.queued.filter((e) => e.kind === "ssh");
  const preselected = blockedOnCapHead(state);
  const signables = state.signables
    || (state.signable ? [state.signable] : []);
  const counts = `${state.liveSshGrants.length} live ssh · `
    + `${signables.length ? `${signables.length} signable · ` : ""}`
    + `${state.queued.length} queued`;

  const overrideHtml = queuedSsh.length ? `
    <h4>override the ssh cap</h4>
    <div class="banner red"><strong>concurrent full shells.</strong>
      the cap is ${state.maxLiveSsh} live ssh grant${
        state.maxLiveSsh === 1 ? "" : "s"} by default because each one
      is a full user shell with no command parsing and no filesystem
      confinement. overriding lets several of those shells be live at
      the same time, each holding its own temporary key. only do this
      for a specific queued proposal you have read.</div>
    ${consequenceBlockHtml(
      state.consequence
        || normalizeConsequence(null, "cap-override",
          { nodeId: state.nodeId }),
      state.ask, { fmtTime })}
    <p>admission is not approval. signing an override only makes the
      one queued ssh proposal you pick below signable despite the cap
      and raises the cap until the override expires (or the live count
      falls back to 1). it grants no shell by itself — that proposal
      still needs its own passkey signature over its exact scope, with
      the full-shell warning unchanged. expiry returns the cap to 1
      automatically and never kills a live grant.</p>
    <fieldset>
      <legend>queued ssh proposal to admit (pick one)</legend>
      ${queuedSsh.map((e) => `
      <label class="check">
        <input type="radio" name="queue-admit" value="${esc(e.id)}"${
          preselected && e.id === preselected.id ? " checked" : ""}>
        <span>#${e.position} — ${esc(e.purpose || e.id)}
          ${askCountBadgeHtml(e.ask, { fmtTime })}
          <span class="mut mono">${esc(e.id)}</span>
          <span class="mut">${esc(blockedReasonFor(e, state, fmtTime))}</span></span>
      </label>`).join("")}
    </fieldset>
    <label for="queue-max-live">raise cap to (max live ssh grants)</label>
    <select id="queue-max-live">
      ${[...new Set([2, 3, 4, 8, 16, 64, 256,
          Math.min(CAP_OVERRIDE_MAX_LIVE_SSH, Math.max(
            CAP_OVERRIDE_MIN_LIVE_SSH, state.maxLiveSsh + 1))])]
        .sort((a, b) => a - b)
        .map((n) => `<option value="${n}"${n === Math.min(
          CAP_OVERRIDE_MAX_LIVE_SSH, Math.max(
            CAP_OVERRIDE_MIN_LIVE_SSH, state.maxLiveSsh + 1))
          ? " selected" : ""}>${n} live ssh grants</option>`).join("")}
    </select>
    <label for="queue-duration">override lasts</label>
    <select id="queue-duration">
      ${CAP_OVERRIDE_DURATIONS.map((d) => `<option value="${d.seconds}"${
        d.seconds === 3600 ? " selected" : ""}>${esc(d.label)}</option>`).join("")}
    </select>
    <label class="check">
      <input type="checkbox" id="queue-understand">
      <span>i understand this allows concurrent full shells, and that
        admission is not approval — the admitted proposal still needs
        its own signature.</span>
    </label>
    <div class="signing" id="queue-override-summary">${preselected
      ? `queued ssh proposal <span class="mono">${esc(preselected.id)}</span>
      is preselected above — it is the one blocked on the cap. tick
      the understanding box to enable signing; admission is not
      approval.`
      : `pick a queued ssh
      proposal above; the exact override you sign will be spelled out
      here first.`}</div>
    <button id="queue-override-btn" class="danger" disabled>
      sign cap override with passkey</button>
    <p class="mut">signed with the local-agent approver passkey (not
      the approve login passkey). no override is ever initiated by
      tacitus, the agent, or the relay — only here, by you.</p>`
  : `<p class="mut">no queued ssh proposal to admit, so there is
      nothing to override. the cap stays ${state.maxLiveSsh}.</p>`;

  const bodyHtml = `
    <p class="mut">node <span class="mono">${esc(state.nodeId || "?")}</span>
      · ssh cap ${state.maxLiveSsh} live grant${state.maxLiveSsh === 1 ? "" : "s"}
      · signable cap ${state.maxSignable ?? 64}${
      state.capOverride ? ` · override active: cap ${
        state.capOverride.maxLiveSsh ?? "?"} until ${
        esc(state.capOverride.expiresAt || "?")}` : ""}</p>
    <h4>live ssh grants (${state.liveSshGrants.length})</h4>
    ${state.liveSshGrants.length
      ? `<ul class="queue-list">${state.liveSshGrants
          .map((g) => liveGrantHtml(g, fmtTime)).join("")}</ul>`
      : `<p class="mut">no live ssh grants.</p>`}
    <h4>signable proposals (${signables.length})</h4>
    ${signables.length
      ? `<ul class="queue-list">${signables.map((e) =>
          proposalEntryHtml(e, fmtTime, "", { signableLink: true }))
          .join("")}</ul>`
      : `<p class="mut">nothing signable right now.</p>`}
    <h4>queued proposals (${state.queued.length})</h4>
    ${state.queued.length
      ? `<ol class="queue-list">${state.queued.map((e) => proposalEntryHtml(
          e, fmtTime,
          `<span class="mut">#${e.position} · ${esc(blockedReasonFor(e, state, fmtTime))}</span>`))
          .join("")}</ol>`
      : `<p class="mut">queue is empty.</p>`}
    ${overrideHtml}`;

  return expandableHtml({
    heading: `proposal queue — ${counts}`,
    bodyHtml,
    esc,
    open: !!opts.open || preselected !== null,
    className: "queue-section",
  });
}

// plain copy for a payload/relay with no queue state (old agent):
// the queue view exists, the data does not yet, and no override
// can be signed from absent data.
export function queueUnavailableHtml(detail = "") {
  return expandableHtml({
    heading: "proposal queue",
    esc,
    className: "queue-section",
    bodyHtml: `<p>no queue state available${detail ? ` (${esc(detail)})` : ""}.
      an older agent does not publish its proposal queue, so there is
      nothing to show and no cap override to sign from here. proposals
      still arrive and sign exactly as before.</p>`,
  });
}
