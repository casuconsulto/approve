// deck cards phone surface (phone-approvals spec, dec 16 2026):
// every casu-deck card parked on the laptop — approval (ask/veto)
// and dialogue — is answerable here too, first answer wins, the
// losing surface names where the answer came from. declarative
// explain/collect only: nothing here is passkey-signed and no deck
// answer can mint a grant; local-agent proposals keep their own
// flows in app.js, untouched.
//
// auth is the approve service's own passcode against the casu-mcp
// relay (POST /deck-cards/v1/auth; dec 18 per-service passcodes —
// APPROVE_PASSCODE_HASH relay-side, legacy shared hash only while
// unset) — or, since dec 17, a registered approve login
// passkey (POST /deck-cards/v1/passkey/login, relay-
// verified; registration bootstrapped from a passcode session).
// passcode stays as the permanent fallback. either way the relay
// issues the same short-lived bearer.
// the token lives in sessionStorage, deliberately not
// localStorage: on ios the installed pwa keeps sessionStorage
// across app switches within a session, so a push tap -> login ->
// answer -> switch away and back stays logged in, but a cold
// start (app fully closed) drops the bearer instead of leaving a
// standing credential on the device. the trade is a passcode
// re-entry after cold starts; the relay session is short-lived
// anyway and a 401 lands back on the login form with the deep
// link preserved.
//
// the pure half (policy/countdown/validation/payload/wording)
// mirrors desktop laplaya-core Dialogue.cs so both surfaces gate
// and word answers the same way; node tests import it directly.
// the dom half only runs from initDeck(), called by app.js.

import { expandableHtml } from "./ui-patterns.js";
import { HISTORY_API, initHistoryExplorer } from "./history.js";

export const DECK_API = "https://mcp.casuconsulto.click/deck-cards/v1";
// card bus (phases 1-2, dec 16 2026): surfaces answer on the
// bus; the build-91 deck relay above stays the fallback when
// the bus is unreachable. same passcode session is the phone
// surface credential + global-allow admin.
export const BUS_API = "https://mcp.casuconsulto.click/cards/v1";
export const APPROVAL_KEY = "__approval"; // reserved, as on desktop

// --- pure: policy + countdown -------------------------------------------

// policy strings are daemon-rendered: "ask:180", "veto:120",
// "always", or absent (dialogues may carry none).
export function parsePolicy(policy) {
  if (typeof policy !== "string" || policy === "") {
    return { mode: null, secs: null };
  }
  const [mode, secsRaw] = policy.split(":");
  const secs = secsRaw === undefined ? null : Number(secsRaw);
  return {
    mode: ["ask", "veto", "always"].includes(mode) ? mode : null,
    secs: Number.isFinite(secs) ? secs : null,
  };
}

export function fmtDuration(secs) {
  const s = Math.max(0, Math.round(secs));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${String(s % 60).padStart(2, "0")}s`;
  return `${Math.floor(s / 3600)}h ${String(Math.floor((s % 3600) / 60)).padStart(2, "0")}m`;
}

// what expiry means for this card, said plainly. veto silence
// auto-approves, ask silence denies, dialogue timeout is an
// explicit no-answer — never dress one up as another.
export function expiryWording(card) {
  const { mode } = parsePolicy(card && card.policy);
  if (mode === "veto") {
    return "veto window lapsed — silence auto-approves this; " +
      "a phone answer is no longer accepted.";
  }
  if (card && card.kind === "dialogue") {
    return "expired — the timeout reports no answer; nothing was sent.";
  }
  return "expired — silence denied this; nothing was executed from this card.";
}

// countdown state from expires_at. paused holds the timer, so a
// paused card is never locally expired even if expires_at passes
// while oz is typing (the daemon owns the real deadline; this is
// presentation + honest disabling only).
export function countdownState(card, nowMs) {
  const paused = !!(card && card.paused);
  const exp = card ? Date.parse(card.expires_at) : NaN;
  if (Number.isNaN(exp)) {
    return {
      remainingSecs: null, expired: false, paused,
      label: paused ? "paused — timer held" : "",
    };
  }
  const remainingSecs = Math.ceil((exp - nowMs) / 1000);
  const expired = remainingSecs <= 0 && !paused;
  const { mode } = parsePolicy(card.policy);
  let label;
  if (!paused && !expired && card.scheduled) {
    label = scheduledLabel(card, nowMs);
  } else if (paused) {
    label = "paused — timer held" +
      (remainingSecs > 0 ? ` at ${fmtDuration(remainingSecs)}` : "");
  } else if (expired) {
    label = mode === "veto" ? "veto window lapsed" : "expired";
  } else if (mode === "veto") {
    label = `auto-approves in ${fmtDuration(remainingSecs)} unless vetoed`;
  } else if (card.kind === "dialogue") {
    label = `expires in ${fmtDuration(remainingSecs)} · timeout reports no answer`;
  } else {
    label = `expires in ${fmtDuration(remainingSecs)} · timeout denies`;
  }
  return { remainingSecs, expired, paused, label };
}

// --- pure: answers --------------------------------------------------------
// answers state: {field_id: "text/choice value" |
// {decision, other_kind, text}} — same shape desktop validates.

function fieldsOf(card) {
  return card && Array.isArray(card.fields) ? card.fields : [];
}
function decisionFieldOf(card) {
  return fieldsOf(card).find((f) => f && f.type === "yes-no-other") || null;
}
function labelOf(field) {
  return field.label ? field.label : field.id;
}

function validateDecision(decision, otherKind, text, label, errors) {
  if (!["yes", "no", "other"].includes(decision)) {
    errors.push(`"${label}": unknown decision "${decision}"`);
    return;
  }
  if (decision === "other") {
    if (otherKind !== "yes-and" && otherKind !== "no-instead") {
      errors.push(`"${label}": other needs yes-and or no-instead`);
    }
    if (!String(text || "").trim()) {
      errors.push(`"${label}": other needs its text`);
    }
  }
}

// mirror of Dialogue.cs ValidateFieldAnswers: required fields gate
// submit, other always needs kind + text, a choice must be one of
// the options, and an approval's decision is mandatory even when
// its field is not marked required (or absent entirely, in which
// case it rides under the reserved __approval key).
export function validateAnswers(card, answers) {
  const errors = [];
  const isApproval = !!card && card.kind === "approval";
  for (const field of fieldsOf(card)) {
    if (!field || typeof field.id !== "string") continue;
    const answer = answers ? answers[field.id] : undefined;
    if (field.type === "text" || field.type === "choice") {
      const value = typeof answer === "string" ? answer.trim() : "";
      if (value === "") {
        if (field.required) errors.push(`"${labelOf(field)}" is required`);
      } else if (field.type === "choice"
          && !(Array.isArray(field.options) && field.options.includes(answer))) {
        errors.push(`"${labelOf(field)}": not one of the options`);
      }
    } else if (field.type === "yes-no-other") {
      const decision = (answer && answer.decision) || "";
      if (decision === "") {
        if (field.required || isApproval) {
          errors.push(`"${labelOf(field)}": pick yes, no, or other`);
        }
      } else {
        validateDecision(decision, answer.other_kind, answer.text,
          labelOf(field), errors);
      }
    }
  }
  if (isApproval && !decisionFieldOf(card)) {
    const reserved = answers ? answers[APPROVAL_KEY] : undefined;
    const decision = (reserved && reserved.decision) || "";
    if (decision === "") errors.push("pick yes, no, or other");
    else validateDecision(decision, reserved.other_kind, reserved.text,
      "approval", errors);
  }
  return errors;
}

// mirror of Dialogue.cs BuildAnswerArgs + the relay contract:
// {card_hash, decision, other_kind, text, answers}. top-level
// decision mirrors the governing (first answered) yes-no-other
// field, or the reserved approval answer; a pure dialogue with
// none sends decision "yes" = submitted, answers are the product.
// unanswered optional fields are omitted; other_kind/text are
// null unless decision is other. card_hash echoes exactly what
// the phone displayed — the daemon refuses a mismatched answer.
export function buildAnswerPayload(card, answers) {
  const node = {};
  let governing = null;
  for (const field of fieldsOf(card)) {
    if (!field || typeof field.id !== "string") continue;
    const answer = answers ? answers[field.id] : undefined;
    if (answer === undefined || answer === null) continue;
    if (field.type === "yes-no-other") {
      if (!answer.decision) continue;
      const other = answer.decision === "other";
      node[field.id] = {
        decision: answer.decision,
        other_kind: other ? answer.other_kind : null,
        text: other ? String(answer.text || "").trim() : null,
      };
      if (!governing) governing = answer;
    } else {
      const value = typeof answer === "string" ? answer.trim() : "";
      if (value === "") continue;
      node[field.id] = value;
    }
  }
  if (!governing && card && card.kind === "approval"
      && answers && answers[APPROVAL_KEY] && answers[APPROVAL_KEY].decision) {
    governing = answers[APPROVAL_KEY];
  }
  const decision = (governing && governing.decision) || "yes";
  const other = decision === "other";
  return {
    card_hash: card ? card.card_hash : null,
    decision,
    other_kind: other ? governing.other_kind : null,
    text: other ? String(governing.text || "").trim() : null,
    answers: node,
  };
}

// --- pure: resolved wording + list shape ----------------------------------

// name the surface that answered; first answer wins and the
// losing surface says so honestly.
export function resolvedWording(card) {
  const via = (card && card.via) || "";
  const decision = (card && card.decision) || "";
  const isDialogue = !!card && card.kind === "dialogue";
  if (via === "global-allow") {
    return "globally allowed — auto-approved, notification only";
  }
  if (via.startsWith("auto:")) {
    const surface = via.slice(5);
    return decision === "no"
      ? `auto-denied by ${surface} standing answer`
      : `auto-approved by ${surface} standing answer`;
  }
  if (via.startsWith("veto:")) {
    return `vetoed on ${via.slice(5)}`;
  }
  if (via === "executor-offline") {
    return "answered but the executor never ran it — not executed late";
  }
  switch (via) {
    case "veto-window":
      return "veto window lapsed — auto-approved";
    case "timeout":
      return isDialogue
        ? "timed out — no answer sent"
        : "timed out — denied by silence";
    case "always":
    case "auto":
      return "auto-approved by policy";
    case "phone":
    case "wpf":
    case "keybind":
    case "desktop": {
      const surface = via === "phone"
        ? "answered on this phone" : "answered on desktop";
      if (decision === "yes") return isDialogue ? surface : `${surface} — approved`;
      if (decision === "no") return `${surface} — denied`;
      if (decision === "other") return `${surface} — other`;
      if (decision === "auto-approved") return `${surface} — auto-approved`;
      return surface;
    }
    default:
      if (decision === "auto-approved") return "auto-approved";
      if (decision === "timeout") {
        return isDialogue
          ? "timed out — no answer sent" : "timed out — denied by silence";
      }
      return via ? `resolved via ${via}` : "resolved";
  }
}

// pending first, soonest expiry first (a veto window about to
// lapse outranks a fresh ask); resolved keep relay order
// (recently resolved, newest first as sent).
export function partitionCards(cards) {
  const list = Array.isArray(cards) ? cards : [];
  const pending = list.filter((c) => c && c.status === "live");
  const resolved = list.filter((c) => c && c.status !== "live");
  const expiry = (c) => {
    const t = Date.parse(c.expires_at);
    return Number.isNaN(t) ? Infinity : t;
  };
  pending.sort((a, b) => expiry(a) - expiry(b));
  return { pending, resolved };
}

// relay exp may be epoch seconds, epoch ms, or an iso string;
// normalize, and treat a missing/unparseable exp as "trust the
// token until the relay 401s" rather than locking oz out locally.
export function normalizeExpMs(exp) {
  if (typeof exp === "number" && Number.isFinite(exp)) {
    return exp > 1e11 ? exp : exp * 1000;
  }
  if (typeof exp === "string" && exp !== "") {
    const asNumber = Number(exp);
    if (Number.isFinite(asNumber)) return normalizeExpMs(asNumber);
    const parsed = Date.parse(exp);
    return Number.isNaN(parsed) ? null : parsed;
  }
  return null;
}

export function sessionUsable(token, exp, nowMs) {
  if (typeof token !== "string" || token === "") return false;
  const expMs = normalizeExpMs(exp);
  return expMs === null || expMs > nowMs;
}

// --- pure: card bus ---------------------------------------------------------

// bus card -> the shape the deck renderer already speaks:
// pending renders as live, resolution via/decision ride along,
// scheduled standing answer + present surfaces preserved.
export function normalizeBusCard(card) {
  if (!card || typeof card !== "object") return card;
  return {
    ...card,
    bus: true,
    status: card.state === "pending" ? "live" : card.state,
    approval_class: card.approval_class || card.class || null,
    via: card.via || (card.resolution && card.resolution.answered_via) || null,
    decision: card.decision ||
      (card.resolution && card.resolution.decision) || null,
  };
}

// scheduled standing answer wording: silence consents to the
// scheduled outcome; any present surface can veto/escalate.
export function scheduledLabel(card, nowMs) {
  const sched = card && card.scheduled;
  if (!sched) return "";
  const at = Date.parse(sched.at);
  const secs = Number.isNaN(at) ? null
    : Math.max(0, Math.ceil((at - nowMs) / 1000));
  const when = secs === null ? "" : ` in ${fmtDuration(secs)}`;
  const what = sched.decision === "yes" ? "auto-approves" : "auto-denies";
  return `${what}${when} (${sched.surface} standing answer) ` +
    "unless vetoed or escalated";
}

// standing answer values for the settings editor.
export function parseStanding(value) {
  if (typeof value !== "string") return { mode: "ask", secs: 30 };
  const [mode, secsRaw] = value.split(":");
  if (mode === "ask" || mode === "ignore") return { mode, secs: 30 };
  if (mode === "auto-yes" || mode === "auto-no") {
    const secs = Number(secsRaw);
    return { mode, secs: Number.isFinite(secs) ? secs : 30 };
  }
  return { mode: "ask", secs: 30 }; // invalid fails closed to ask
}

export function formatStanding(mode, secs) {
  if (mode === "ask" || mode === "ignore") return mode;
  const n = Math.max(0, Math.min(3600, Math.round(Number(secs) || 0)));
  return `${mode}:${n}`;
}

export const BUS_POLICY_CLASSES = [
  "player.playback", "player.transport", "player.queue",
  "hub.lifecycle", "dialogue", "default",
];

// bus answer payload: the deck payload plus the hash-bound
// signed-answer structure. signature is null in v1: a passkey
// *login* session names itself passkey-session here (and the
// relay token carries the same fact, so the bus audit agrees),
// but per-card passkey signing is still the named gap, never
// faked — grant cards are not bus cards.
export function buildBusAnswerPayload(card, answers,
    authMethod = "passcode-session") {
  const payload = buildAnswerPayload(card, answers);
  return {
    ...payload,
    signed_answer: {
      card_id: card ? card.id : null,
      card_hash: card ? card.card_hash : null,
      decision: payload.decision,
      surface: "phone",
      auth_method: authMethod === "passkey-session"
        ? "passkey-session" : "passcode-session",
      signature: null,
    },
  };
}

// --- pure: approve login passkey (dec 17) --------------------------------------
// relay-verified passkey alongside the passcode: challenge from
// POST /deck-cards/v1/passkey/challenge, assertion/registration
// payloads back to the relay. rp is this origin, UV required.
// this is the approve LOGIN registry (casu-mcp passkeys.json):
// it opens the approve session and signs nothing. the
// local-agent proposal-signing approver is a different
// credential in a different store (approvers.json on the
// laptop) under the SAME rp — see assets/registries.js. every
// label here says "approve login" so the two never blur.

export const PASSKEY_RP_ID = "approve.casuconsulto.click";

export function b64urlEncodeBytes(bytes) {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = "";
  for (const byte of view) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_")
    .replace(/=+$/, "");
}

export function b64urlDecodeBytes(text) {
  const padded = String(text).replace(/-/g, "+").replace(/_/g, "/")
    + "=".repeat((4 - (String(text).length % 4)) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
}

// transports ride every descriptor (oz dec 20 shared-auth
// shape): the casu-mcp legacy challenge returns credential ids
// only, stripping the transports webauthn.py stored, so without
// this the browser is never told hybrid is allowed and desktop
// loses the cross-device qr offer. internal = this device /
// synced credential manager, hybrid = phone as authenticator.
function credentialDescriptors(ids) {
  return (Array.isArray(ids) ? ids : [])
    .filter((id) => typeof id === "string" && id !== "")
    .map((id) => ({ type: "public-key", id: b64urlDecodeBytes(id),
      transports: ["internal", "hybrid"] }));
}

// navigator.credentials.get options from a relay challenge body.
export function passkeyLoginOptions(challengeBody) {
  return {
    challenge: b64urlDecodeBytes(challengeBody.challenge),
    rpId: challengeBody.rp_id || PASSKEY_RP_ID,
    allowCredentials: credentialDescriptors(
      challengeBody.allow_credentials),
    userVerification: "required",
    timeout: 120000,
  };
}

// navigator.credentials.create options: attestation none (the
// relay parses the COSE key out of authData itself), resident
// key required (oz dec 20 shared-auth shape: discoverable /
// synced, one credential everywhere, no per-device copy), UV
// required. rp id comes from the server challenge body — see
// the rp audit in assets/registries.js before touching it.
export function passkeyRegisterOptions(challengeBody) {
  return {
    challenge: b64urlDecodeBytes(challengeBody.challenge),
    rp: { id: challengeBody.rp_id || PASSKEY_RP_ID,
          name: "approve login (deck cards, signs nothing)" },
    user: {
      id: new TextEncoder().encode("oz-approve"),
      name: "oz (approve login)",
      displayName: "oz (approve login)",
    },
    pubKeyCredParams: [
      { type: "public-key", alg: -7 },    // ES256
      { type: "public-key", alg: -8 },    // EdDSA
      { type: "public-key", alg: -257 },  // RS256
    ],
    authenticatorSelection: {
      residentKey: "required",
      userVerification: "required",
    },
    attestation: "none",
    excludeCredentials: credentialDescriptors(
      challengeBody.exclude_credentials
        || challengeBody.allow_credentials),
    timeout: 120000,
  };
}

// assertion credential -> relay payload (same shape app.js sends
// the agent for proposals).
export function buildPasskeyAssertion(cred) {
  return {
    credential_id: b64urlEncodeBytes(cred.rawId),
    authenticator_data: b64urlEncodeBytes(
      cred.response.authenticatorData),
    client_data_json: b64urlEncodeBytes(cred.response.clientDataJSON),
    signature: b64urlEncodeBytes(cred.response.signature),
  };
}

// registration credential -> relay payload. transports from
// getTransports() ride along so casu-mcp stores them
// (webauthn.py finish_enrollment; the legacy translator already
// forwards body.transports) and later allowCredentials can
// preserve them end to end — dropping them here was the break
// in that chain. absent/throwing getTransports sends none; the
// login descriptors above still declare [internal, hybrid].
export function buildPasskeyRegistration(cred, label = "") {
  let transports = [];
  try {
    const got = cred.response.getTransports
      ? cred.response.getTransports() : [];
    if (Array.isArray(got)) {
      transports = got.filter((t) => typeof t === "string" && t);
    }
  } catch { /* authenticator would not say; store none */ }
  return {
    credential_id: b64urlEncodeBytes(cred.rawId),
    attestation_object: b64urlEncodeBytes(
      cred.response.attestationObject),
    client_data_json: b64urlEncodeBytes(cred.response.clientDataJSON),
    transports,
    label,
  };
}


// --- pure: login form shape (dec 18) --------------------------------------
// the passcode form is first and primary, always: dec 18 oz hit
// "no passkey registered for dashboard" as a dead end because the
// passkey button sat primary on top, its failure re-rendered the
// login (wiping the typed passcode), and the passcode form sat
// below it under a dashboard name. passkey is the secondary path;
// when the relay says none is registered the button becomes an
// enabled register path (dec 18 evening: a greyed-out button read
// as broken — the login registry really was empty; oz's
// enrolled approver is a different credential in a different
// store under the same rp, which is exactly the conflation
// assets/registries.js now names everywhere).
// tapping it arms pendingRegister and focuses/submits the
// passcode form; enrollment itself stays session-gated. enter in the passcode
// field submits the form (real <form> + submit button).
// passkeyState: "unknown" | "registered" | "unregistered" |
// "unsupported". message is trusted html from our own wording.

function escapeAttr(value) {
  return String(value).replace(/&/g, "&amp;").replace(/</g, "&lt;")
    .replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

export function deckLoginPasskeyHtml(passkeyState = "unknown") {
  if (passkeyState === "unregistered") {
    return `<button id="deck-passkey-register-btn" type="button">
        register an approve login passkey</button>
      <p class="mut">no approve login passkey registered yet.
      this registry is server-side (casu-mcp passkeys.json): it
      opens deck cards and signs nothing. it is not the
      local-agent proposal-signing approver (approvers.json on
      the laptop) — that one can't log in here, and a login
      passkey can't sign proposals. tap register, enter the
      approve passcode above once, and you'll land on the
      register button. the passcode keeps working either way.
      enroll in an authenticator this device can reach (phone,
      or a synced one like bitwarden) — a desktop platform
      passkey (e.g. windows hello) is invisible to this
      phone.</p>`;
  }
  if (passkeyState === "unsupported") {
    return `<button id="deck-passkey-login-btn" type="button"
        disabled>log in with approve login passkey</button>
      <p class="mut">no passkey support in this browser — the
      passcode above is the way in here.</p>`;
  }
  return `<button id="deck-passkey-login-btn" type="button">
      log in with approve login passkey</button>
    <p class="mut">or use a registered approve login passkey
    instead — it only opens this session, it signs no
    proposals. the passcode above always works too. if the
    prompt offers no key on this phone, the registered one may
    be desktop platform-bound (e.g. windows hello): that
    credential cannot be detected here — log in with the
    passcode and enroll once on the phone (or in a synced
    authenticator) under settings below.</p>`;
}

export function deckLoginHtml({ message = "", passkeyState = "unknown",
                                passcodeValue = "", wrap = false } = {}) {
  return `
      ${wrap ? `<div class="card"><h2>deck cards</h2>` : ""}
        <p>cards parked on the laptop — approvals and questions —
        answerable here too. log in with the approve passcode
        (its own passcode, not the dashboard's) or a registered
        approve login passkey. deck answers still sign nothing
        and cannot mint a grant; the login passkey here only
        opens the approve session — signing local-agent
        proposals takes the separate approver key enrolled on
        the laptop.</p>
        ${message ? `<div class="banner red">${message}</div>` : ""}
        <form id="deck-login-form">
          <label for="deck-passcode">approve passcode</label>
          <input id="deck-passcode" type="password"
            autocomplete="current-password" autocapitalize="none"
            spellcheck="false" value="${escapeAttr(passcodeValue)}">
          <button id="deck-login-btn" class="primary"
            type="submit">log in with passcode</button>
        </form>
        <div id="deck-passkey-login">
          ${deckLoginPasskeyHtml(passkeyState)}
        </div>
        <p class="mut">the session lives in this tab's session
        storage only — it survives switching apps, and is gone when
        the app fully closes.</p>
      ${wrap ? "</div>" : ""}`;
}

// --- dom surface ------------------------------------------------------------

const TOKEN_KEY = "approve.deck_token";
const EXP_KEY = "approve.deck_exp";
const AUTH_METHOD_KEY = "approve.deck_auth_method";
const POLL_MS = 5000;

export function initDeck({ mode, phoneId = null, show, status, esc }) {
  const root = document.querySelector(mode === "detail" ? "#deck" : "#deck-home");
  if (!root) return;
  if (mode === "detail") show("deck");

  let token = null;
  let tokenExp = null;
  // how this session was minted: "passkey-session" when the
  // passkey login issued it, else passcode. rides into the bus
  // signed_answer auth_method; the relay token carries the same
  // fact server-side, so the audit doesn't trust this copy.
  let authMethod = "passcode-session";
  try {
    token = sessionStorage.getItem(TOKEN_KEY);
    tokenExp = sessionStorage.getItem(EXP_KEY);
    if (sessionStorage.getItem(AUTH_METHOD_KEY) === "passkey-session") {
      authMethod = "passkey-session";
    }
  } catch { /* private mode: login still works, just not remembered */ }

  let card = null;          // detail: current card as last fetched
  let answers = {};         // detail: in-progress answers, survive polls
  let submitting = false;
  let answeredLocally = false;
  let pollTimer = null;
  let tickTimer = null;
  let pauseDesired = false;
  let pauseSent = false;
  let pauseTimer = null;

  const saveSession = (newToken, exp, method = "passcode-session") => {
    token = newToken;
    tokenExp = exp === undefined ? null : exp;
    authMethod = method === "passkey-session"
      ? "passkey-session" : "passcode-session";
    try {
      sessionStorage.setItem(TOKEN_KEY, token);
      sessionStorage.setItem(AUTH_METHOD_KEY, authMethod);
      if (tokenExp === null) sessionStorage.removeItem(EXP_KEY);
      else sessionStorage.setItem(EXP_KEY, String(tokenExp));
    } catch { /* see above */ }
  };
  const clearSession = () => {
    token = null;
    tokenExp = null;
    authMethod = "passcode-session";
    try {
      sessionStorage.removeItem(TOKEN_KEY);
      sessionStorage.removeItem(EXP_KEY);
      sessionStorage.removeItem(AUTH_METHOD_KEY);
    } catch { /* see above */ }
  };

  async function deckFetch(path, options = {}) {
    return apiFetch(DECK_API, path, options);
  }
  async function busFetch(path, options = {}) {
    return apiFetch(BUS_API, path, options);
  }
  async function apiFetch(base, path, options = {}) {
    let resp;
    try {
      resp = await fetch(base + path, {
        method: options.method || "GET",
        headers: {
          "content-type": "application/json",
          ...(options.auth === false || !token
            ? {} : { authorization: `Bearer ${token}` }),
        },
        body: options.body === undefined
          ? undefined : JSON.stringify(options.body),
      });
    } catch {
      return { status: 0, body: null }; // network failure
    }
    let body = null;
    try { body = await resp.json(); } catch { /* non-json */ }
    return { status: resp.status, body };
  }

  // phone presence on the bus: foreground = present. the
  // heartbeat (30s while open) plus visibility changes are
  // the signal; stale after 180s bus-side, so a closed pwa
  // neither auto-answers nor blocks. registration is
  // idempotent and carries no policy (settings own that).
  let presenceTimer = null;
  async function sendPresence() {
    if (!token) return;
    await busFetch("/surfaces/phone/presence", {
      method: "POST",
      body: { present: !document.hidden },
    });
  }
  async function registerPhoneSurface() {
    if (!token) return;
    await busFetch("/surfaces", {
      method: "POST",
      body: {
        surface_id: "phone", kind: "phone",
        capabilities: ["render", "answer", "notify"],
        presence: { present: !document.hidden },
      },
    });
    if (presenceTimer) clearInterval(presenceTimer);
    presenceTimer = setInterval(sendPresence, 30000);
  }

  const relayProblem = (code) => {
    if (code === 0) {
      return "<strong>relay unreachable.</strong> the laptop card is " +
        "unaffected and still answerable on desktop; retry here when " +
        "the connection is back.";
    }
    if (code === 503) {
      return "<strong>deck cards not configured on the relay</strong> " +
        "(503 — no approve passcode hash set). desktop answering " +
        "is unaffected.";
    }
    return `<strong>relay error (${code}).</strong> desktop answering ` +
      "is unaffected; retry may work.";
  };

  function stopTimers() {
    if (pollTimer) clearInterval(pollTimer);
    if (tickTimer) clearInterval(tickTimer);
    if (pauseTimer) clearTimeout(pauseTimer);
    pollTimer = tickTimer = pauseTimer = null;
  }

  // --- login ---------------------------------------------------------------

  // passkey login: relay challenge -> credentials.get (UV
  // required, rp approve.casuconsulto.click) -> relay verifies
  // and issues the same session token as the passcode. secondary
  // to the passcode form (dec 18): the form renders first and
  // primary, the relay's registered state is probed on render so
  // an unregistered passkey shows disabled-with-note instead of
  // a clickable dead end, and every re-render preserves whatever
  // passcode is already typed.
  let passkeyState = window.PublicKeyCredential
    ? "unknown" : "unsupported";
  let passkeyProbing = false;
  // armed by the register button (or ?register-passkey=1 from a
  // detail deep link): after the passcode login lands, scroll
  // straight to the register section instead of leaving oz to
  // hunt for it below the card list.
  let pendingRegister = mode === "home"
    && new URLSearchParams(location.search).has("register-passkey");

  async function probePasskeyRegistered() {
    if (passkeyState !== "unknown" || passkeyProbing) return;
    passkeyProbing = true;
    try {
      const { status: code, body } = await deckFetch(
        "/passkey/challenge", {
          method: "POST", auth: false, body: { purpose: "login" },
        });
      if (code === 200 && body && typeof body.registered === "boolean") {
        passkeyState = body.registered ? "registered" : "unregistered";
        // update only the passkey section in place — a full
        // re-render here is what used to wipe a typed passcode.
        const el = root.querySelector("#deck-passkey-login");
        if (el) {
          el.innerHTML = deckLoginPasskeyHtml(passkeyState);
          wirePasskeyButton();
        }
      }
      // probe failure: leave the button enabled; clicking retries
      // and reports, passcode form unaffected either way.
    } finally {
      passkeyProbing = false;
    }
  }

  function wirePasskeyButton() {
    const btn = root.querySelector("#deck-passkey-login-btn");
    if (btn && !btn.disabled) {
      btn.addEventListener("click", () => passkeyLogin(btn));
    }
    const reg = root.querySelector("#deck-passkey-register-btn");
    if (reg) {
      reg.addEventListener("click", () => {
        pendingRegister = true;
        const input = root.querySelector("#deck-passcode");
        const form = root.querySelector("#deck-login-form");
        if (input && input.value && form) {
          form.requestSubmit(); // passcode already typed: go
        } else if (input) {
          input.focus();
          status("enter the approve passcode once — then you'll " +
            "land on the register button.");
        }
      });
    }
  }

  async function passkeyLogin(btn) {
    if (!window.PublicKeyCredential) {
      passkeyState = "unsupported";
      renderLogin("<strong>no passkey support in this browser.</strong> " +
        "log in with the approve passcode above.");
      return;
    }
    btn.disabled = true;
    try {
      const { status: code, body } = await deckFetch(
        "/passkey/challenge", {
          method: "POST", auth: false, body: { purpose: "login" },
        });
      if (code !== 200 || !body || !body.challenge) {
        renderLogin(relayProblem(code === 200 ? 502 : code) +
          " the passcode above still works.");
        return;
      }
      if (!body.registered) {
        passkeyState = "unregistered";
        renderLogin("<strong>no approve login passkey " +
          "registered yet.</strong> tap register below and " +
          "enter the passcode once — the local-agent " +
          "proposal-signing approver is a different credential " +
          "(approvers.json on the laptop) and can't log in " +
          "here, and a login passkey can't sign proposals.");
        return;
      }
      passkeyState = "registered";
      const cred = await navigator.credentials.get({
        publicKey: passkeyLoginOptions(body),
      });
      if (!cred) throw new Error("no credential returned");
      const login = await deckFetch("/passkey/login", {
        method: "POST", auth: false,
        body: { assertion: buildPasskeyAssertion(cred) },
      });
      if (login.status === 200 && login.body
          && typeof login.body.token === "string") {
        saveSession(login.body.token, login.body.expires_at,
          "passkey-session");
        status("");
        load(); // deep link preserved, same as passcode login
        return;
      }
      renderLogin(login.status === 401
        ? "<strong>passkey refused.</strong> try again, or log in " +
          "with the approve passcode above."
        : relayProblem(login.status) + " the passcode above still works.");
    } catch (err) {
      renderLogin("<strong>passkey login didn't complete</strong> (" +
        esc((err && err.message) || err) + "). log in with the " +
        "approve passcode above.");
    }
  }

  function renderLogin(message = "") {
    stopTimers();
    // preserve a typed passcode across re-renders (passkey
    // failure banners, wrong-passcode retry): same tab, same
    // device, value oz already typed — wiping it was half the
    // dec 18 trap.
    const typed = root.querySelector("#deck-passcode")?.value ?? "";
    root.innerHTML = deckLoginHtml({
      message,
      passkeyState,
      passcodeValue: typed,
      wrap: mode === "detail",
    });
    wirePasskeyButton();
    root.querySelector("#deck-login-form")
      .addEventListener("submit", async (event) => {
        event.preventDefault();
        const passcode = root.querySelector("#deck-passcode").value;
        if (!passcode) return;
        const btn = root.querySelector("#deck-login-btn");
        btn.disabled = true;
        const { status: code, body } = await deckFetch("/auth", {
          method: "POST", auth: false, body: { passcode },
        });
        if (code === 200 && body && typeof body.token === "string") {
          saveSession(body.token, body.expires_at);
          status("");
          if (pendingRegister && mode === "detail") {
            // register section lives on home; sessionStorage
            // carries the session across, cards are listed there
            location.href = "/?register-passkey=1";
            return;
          }
          load(); // deep link preserved: same url, same card
          return;
        }
        btn.disabled = false;
        renderLogin(code === 401
          ? "<strong>wrong passcode.</strong> try again — this is " +
            "the approve passcode, not the dashboard's."
          : code === 429
            ? "<strong>too many tries.</strong> wait a bit, then retry."
            : relayProblem(code));
      });
    const input = root.querySelector("#deck-passcode");
    if (input && mode === "detail") input.focus();
    probePasskeyRegistered();
  }

  function sessionExpired() {
    clearSession();
    renderLogin("<strong>session expired.</strong> log in again — " +
      (mode === "detail"
        ? "the card link is preserved."
        : "nothing was answered by this."));
  }

  // --- list (bare page) ------------------------------------------------------

  function cardMeta(c) {
    const bits = [c.kind, c.policy, c.approval_class]
      .filter((b) => typeof b === "string" && b !== "");
    return bits.map((b) => `<span class="chip">${esc(b)}</span>`).join("");
  }

  function renderList(cards) {
    const { pending, resolved } = partitionCards(cards);
    const pendingHtml = pending.map((c) => {
      const cd = countdownState(c, Date.now());
      return `<a class="deck-item" href="/?deck=${encodeURIComponent(c.phone_id)}">
        <span class="deck-item-title">${esc(c.title || "(untitled card)")}</span>
        <span class="deck-meta">${cardMeta(c)}
          ${c.paused ? `<span class="chip paused-badge">paused</span>` : ""}</span>
        <span class="countdown" data-deck-countdown
          data-kind="${esc(c.kind || "")}" data-policy="${esc(c.policy || "")}"
          data-expires="${esc(c.expires_at || "")}"
          data-paused="${c.paused ? "1" : ""}">${esc(cd.label)}</span>
      </a>`;
    }).join("");
    const resolvedHtml = resolved.map((c) => `
      <div class="deck-item resolved">
        <span class="deck-item-title">${esc(c.title || "(untitled card)")}</span>
        <span class="deck-meta">${cardMeta(c)}</span>
        <span class="mut">${esc(resolvedWording(c))}</span>
      </div>`).join("");
    listRoot().innerHTML = `
      ${pending.length
        ? `<h3 class="deck-heading">waiting (${pending.length})</h3>${pendingHtml}`
        : `<p class="mut">nothing waiting. when tacitus parks a card
           on the laptop it shows up here and rings this phone.</p>`}
      ${resolved.length
        ? `<h3 class="deck-heading">recently resolved</h3>${resolvedHtml}` : ""}`;
  }

  async function loadList() {
    // bus first; build-91 relay is the fallback when the bus
    // is unreachable (migration no-break).
    const bus = await busFetch("/cards");
    if (bus.status === 401) { sessionExpired(); return; }
    if (bus.status === 200 && bus.body && Array.isArray(bus.body.cards)) {
      renderList(bus.body.cards.map(normalizeBusCard));
      return;
    }
    const { status: code, body } = await deckFetch("/cards");
    if (code === 401) { sessionExpired(); return; }
    if (code !== 200 || !body || !Array.isArray(body.cards)) {
      listRoot().innerHTML =
        `<div class="banner red">${relayProblem(code === 200 ? 502 : code)}</div>`;
      return;
    }
    renderList(body.cards);
  }

  // list and settings live in separate containers so the 5s
  // list poll never clobbers a settings edit in progress.
  function listRoot() {
    let el = root.querySelector("#deck-list");
    if (!el) {
      root.innerHTML =
        `<div id="deck-list"></div><div id="deck-history"></div>` +
        `<div id="deck-passkey"></div>` +
        `<div id="deck-settings"></div>`;
      el = root.querySelector("#deck-list");
      renderHistory();
      renderPasskeySettings();
      renderSettings();
    }
    return el;
  }

  // --- approval history explorer (read-only) -------------------------------
  // past + pending approvals from the casu-mcp ledger, behind
  // this same approve session (the ledger accepts the
  // deck_cards session as the phone surface). expandable per
  // the interface pattern; loads lazily on first expand.
  function renderHistory() {
    const el = root.querySelector("#deck-history");
    if (!el || mode !== "home" || !token) return;
    initHistoryExplorer({
      el,
      esc,
      fetchHistory: (path) => apiFetch(HISTORY_API, path),
      onUnauthorized: sessionExpired,
    });
  }

  // --- passkey registration (logged-in settings) ---------------------------
  // one-time enrollment, gated by the existing session (passcode
  // the first time): relay challenge -> credentials.create
  // (attestation none, UV required, resident key required) ->
  // relay stores the public key. after this, "log in with
  // passkey" and the notify passkey button work; the passcode
  // stays as fallback either way.
  function renderPasskeySettings() {
    const el = root.querySelector("#deck-passkey");
    if (!el || mode !== "home" || !token) return;
    el.innerHTML = `
      <h3 class="deck-heading">approve login passkey</h3>
      <p class="mut">register an approve login passkey in the
      approve login registry (server-side, casu-mcp
      passkeys.json) — deck cards, card-bus settings, approval
      history, and notification setup then take this passkey
      instead of the passcode. the passcode keeps working as
      fallback. one synced credential is the goal, not a copy
      per device: enroll in an authenticator this device can
      reach (phone, or a synced one like bitwarden) — a desktop
      platform passkey (e.g. windows hello) lives on that
      desktop only and this phone cannot detect it, so one
      phone enrollment is what makes login work here.
      <strong>this key signs nothing:</strong> it
      cannot approve local-agent proposals. that takes the
      local-agent proposal-signing approver, enrolled on the
      laptop with <code>local-agent approve enroll</code> and
      the one-time code card below.</p>
      <button id="deck-register-passkey" class="primary">
        register approve login passkey</button>
      <p class="mut" id="deck-passkey-status"></p>`;
    const statusEl = el.querySelector("#deck-passkey-status");
    const btn = el.querySelector("#deck-register-passkey");
    if (pendingRegister) {
      pendingRegister = false;
      statusEl.textContent = "you're in — tap register and " +
        "approve the passkey prompt (Bitwarden / this device).";
      el.scrollIntoView({ behavior: "smooth", block: "start" });
    }
    // say whether one is already registered, so a second device
    // enrollment doesn't read as starting over (or hit a 409
    // blind). probe failure leaves the button as-is.
    deckFetch("/passkey/challenge", {
      method: "POST", auth: false, body: { purpose: "login" },
    }).then(({ status: code, body }) => {
      if (code === 200 && body && body.registered
          && !statusEl.textContent) {
        statusEl.textContent = "an approve login passkey is " +
          "already registered. if this device can already use " +
          "it (synced authenticator), no new enrollment is " +
          "needed — registering again is only for a credential " +
          "this device can reach when the existing one is " +
          "desktop platform-bound. still not a " +
          "proposal-signing approver.";
        btn.textContent =
          "register a login passkey this device can use";
      }
    }).catch(() => {});
    btn.addEventListener("click", async () => {
      if (!window.PublicKeyCredential) {
        statusEl.textContent =
          "no passkey support in this browser; passcode login " +
          "still works.";
        return;
      }
      btn.disabled = true;
      try {
        const { status: code, body } = await deckFetch(
          "/passkey/challenge", {
            method: "POST", body: { purpose: "register" },
          });
        if (code === 401) { sessionExpired(); return; }
        if (code !== 200 || !body || !body.challenge) {
          statusEl.textContent =
            `couldn't get a registration challenge (${code}).`;
          return;
        }
        const cred = await navigator.credentials.create({
          publicKey: passkeyRegisterOptions(body),
        });
        if (!cred) throw new Error("no credential returned");
        const reg = await deckFetch("/passkey/register", {
          method: "POST",
          body: buildPasskeyRegistration(cred, "approve login passkey"),
        });
        if (reg.status === 401) { sessionExpired(); return; }
        if (reg.status === 200) passkeyState = "registered";
        statusEl.textContent = reg.status === 200
          ? "approve login passkey registered (server-side " +
            "registry). next login can use “log in with approve " +
            "login passkey”; the passcode still works too. " +
            "this key cannot sign local-agent proposals — " +
            "enroll an approver on the laptop for that."
          : reg.status === 409
            ? "that passkey is already registered in the " +
              "approve login registry."
            : `registration refused (${reg.status}). passcode ` +
              "login is unaffected.";
      } catch (err) {
        statusEl.textContent = "passkey registration didn't " +
          "complete (" + ((err && err.message) || err) +
          "). passcode login is unaffected.";
      } finally {
        btn.disabled = false;
      }
    });
  }

  // --- bus settings (passcode session = admin) -----------------------------
  // per-surface standing answers for this phone, plus the
  // global-allow admin config. invalid values fail closed to
  // ask bus-side; grant classes can never be globally allowed.

  async function renderSettings() {
    const el = root.querySelector("#deck-settings");
    if (!el || mode !== "home" || !token) return;
    const [globalRes, phoneRes, surfacesRes] = await Promise.all([
      busFetch("/policy/global"),
      busFetch("/surfaces/phone/policy"),
      busFetch("/surfaces"),
    ]);
    if (globalRes.status !== 200) {
      el.innerHTML = "";
      return; // bus unreachable: relay fallback, no settings
    }
    const global = globalRes.body.policy || {};
    const phonePolicy = (phoneRes.body && phoneRes.body.policy) || {};
    const surfaces = (surfacesRes.body && surfacesRes.body.surfaces) || [];
    const presenceBits = surfaces.map((s) =>
      `${esc(s.surface_id)}: ${s.present ? "present" : "absent"}`)
      .join(" · ");
    const row = (cls) => {
      const { mode: standingMode, secs } =
        parseStanding(phonePolicy[cls]);
      const options = ["ask", "auto-yes", "auto-no", "ignore"]
        .map((m) => `<option value="${m}"${m === standingMode ? " selected" : ""}>${m}</option>`)
        .join("");
      return `<div class="deck-setting">
        <label>${esc(cls)}</label>
        <select data-standing-class="${esc(cls)}">${options}</select>
        <input type="number" min="0" max="3600" value="${secs}"
          data-standing-secs="${esc(cls)}" aria-label="seconds">
        <span class="mut">secs</span>
      </div>`;
    };
    // expandable per the interface pattern (oz dec 18): more
    // than 2-3 settings items, so collapsed behind its
    // heading until clicked.
    el.innerHTML = expandableHtml({
      heading: "card bus settings",
      esc,
      bodyHtml: `
      <p class="mut">standing answers from this phone: a present
      surface's auto-yes/auto-no schedules a veto window; any
      present surface can veto or escalate; silence consents.
      an absent phone neither answers nor blocks.
      ${presenceBits ? `<br>surfaces — ${presenceBits}` : ""}</p>
      ${BUS_POLICY_CLASSES.map(row).join("")}
      <button id="deck-save-phone-policy" class="primary">
        save phone standing answers</button>
      <div class="deck-setting">
        <label>global allow (comma-separated classes)</label>
        <input type="text" id="deck-global-allow"
          value="${esc((global.global_allow || []).join(", "))}"
          placeholder="e.g. player.playback">
      </div>
      <div class="deck-setting">
        <label>min objection secs (timer-zero clamp)</label>
        <input type="number" min="0" max="3600"
          id="deck-min-objection"
          value="${esc(String(global.min_objection_secs ?? 10))}">
      </div>
      <p class="mut">a globally allowed class bypasses
      confirmation on every surface and arrives as a
      notification only. grant classes can never be allowed.</p>
      <button id="deck-save-global" class="primary">
        save global allow</button>
      <p class="mut" id="deck-settings-status"></p>`,
    });
    const statusEl = el.querySelector("#deck-settings-status");
    el.querySelector("#deck-save-phone-policy")
      .addEventListener("click", async () => {
        const policy = {};
        el.querySelectorAll("[data-standing-class]").forEach((sel) => {
          const cls = sel.dataset.standingClass;
          const secs = el.querySelector(
            `[data-standing-secs="${CSS.escape(cls)}"]`).value;
          policy[cls] = formatStanding(sel.value, secs);
        });
        const { status: code } = await busFetch(
          "/surfaces/phone/policy",
          { method: "PUT", body: { policy } });
        statusEl.textContent = code === 200
          ? "phone standing answers saved."
          : `save failed (${code}).`;
      });
    el.querySelector("#deck-save-global")
      .addEventListener("click", async () => {
        const allow = el.querySelector("#deck-global-allow").value
          .split(",").map((v) => v.trim()).filter(Boolean);
        const minObjection = Number(
          el.querySelector("#deck-min-objection").value);
        const { status: code, body } = await busFetch(
          "/policy/global", {
            method: "PUT",
            body: { global_allow: allow,
                    min_objection_secs: minObjection },
          });
        statusEl.textContent = code === 200
          ? "global allow saved."
          : `save failed (${code})${body && body.error ? ": " + body.error : ""}.`;
      });
  }

  // --- detail ----------------------------------------------------------------

  // other-text focus pauses the daemon timer, blur resumes —
  // debounced so tabbing between other fields doesn't flap it,
  // failures non-fatal (the card just keeps its clock).
  function setPause(desired) {
    pauseDesired = desired;
    if (pauseTimer) clearTimeout(pauseTimer);
    pauseTimer = setTimeout(async () => {
      pauseTimer = null;
      if (pauseDesired === pauseSent) return;
      if (!card || card.status !== "live" || answeredLocally) return;
      const sending = pauseDesired;
      const { status: code } = card.bus
        ? await busFetch(
            `/cards/${encodeURIComponent(card.id)}/object`,
            { method: "POST",
              body: { action: sending ? "pause" : "resume" } })
        : await deckFetch(
            `/cards/${encodeURIComponent(phoneId)}/pause`,
            { method: "POST", body: { paused: sending } });
      if (code === 200) pauseSent = sending;
    }, 300);
  }

  function ynoFieldHtml(field) {
    const answer = answers[field.id] || {};
    const seg = (value, label) =>
      `<button type="button" class="seg-btn${answer.decision === value ? " selected" : ""}"
        data-yno="${esc(field.id)}" data-decision="${value}">${label}</button>`;
    const kindSeg = (value, label) =>
      `<button type="button" class="seg-btn${answer.other_kind === value ? " selected" : ""}"
        data-yno-kind="${esc(field.id)}" data-kind="${value}">${label}</button>`;
    return `
      <div class="deck-field" data-field="${esc(field.id)}">
        <label>${esc(labelOf(field))}${field.required ? " *" : ""}</label>
        <div class="seg">${seg("yes", "yes")}${seg("no", "no")}${seg("other", "other")}</div>
        <div class="deck-other" ${answer.decision === "other" ? "" : "hidden"}>
          <div class="seg seg-small">
            ${kindSeg("yes-and", "yes, and…")}${kindSeg("no-instead", "no, instead…")}
          </div>
          <textarea data-yno-text="${esc(field.id)}" rows="3"
            placeholder="say it plainly — this text goes back with the answer"
            >${esc(answer.text || "")}</textarea>
          <p class="mut">typing here pauses the timer; leaving the
          box resumes it.</p>
        </div>
      </div>`;
  }

  function fieldHtml(field) {
    if (!field || typeof field.id !== "string") return "";
    if (field.type === "yes-no-other") return ynoFieldHtml(field);
    if (field.type === "choice") {
      const options = Array.isArray(field.options) ? field.options : [];
      return `
        <div class="deck-field" data-field="${esc(field.id)}">
          <label>${esc(labelOf(field))}${field.required ? " *" : ""}</label>
          ${options.map((option) => `
            <label class="check">
              <input type="radio" name="deck-${esc(field.id)}"
                value="${esc(option)}" data-choice="${esc(field.id)}"
                ${answers[field.id] === option ? "checked" : ""}>
              ${esc(option)}
            </label>`).join("")}
        </div>`;
    }
    // text (and anything unknown renders as text rather than vanishing)
    const value = typeof answers[field.id] === "string" ? answers[field.id] : "";
    const placeholder = field.placeholder
      ? ` placeholder="${esc(field.placeholder)}"` : "";
    return `
      <div class="deck-field" data-field="${esc(field.id)}">
        <label for="deck-field-${esc(field.id)}">${esc(labelOf(field))}${field.required ? " *" : ""}</label>
        ${field.multiline
          ? `<textarea id="deck-field-${esc(field.id)}" rows="4"
               data-text="${esc(field.id)}"${placeholder}>${esc(value)}</textarea>`
          : `<input id="deck-field-${esc(field.id)}" type="text"
               data-text="${esc(field.id)}" value="${esc(value)}"
               autocomplete="off"${placeholder}>`}
      </div>`;
  }

  function detailFields() {
    const fields = fieldsOf(card).slice();
    if (card.kind === "approval" && !decisionFieldOf(card)) {
      fields.push({
        id: APPROVAL_KEY, label: "your call",
        type: "yes-no-other", required: true,
      });
    }
    return fields;
  }

  function renderDetail() {
    const cd = countdownState(card, Date.now());
    const resolved = card.status !== "live";
    const disabled = resolved || answeredLocally || cd.expired || submitting;
    root.innerHTML = `
      <p><a class="deck-back" href="/">← all deck cards</a></p>
      <div class="card${resolved ? " deck-resolved" : ""}">
        <h2>${esc(card.title || "(untitled card)")}</h2>
        <div class="deck-meta">${cardMeta(card)}
          ${card.bus ? `<span class="chip">card bus</span>` : ""}
          ${card.signing ? `<span class="chip">signing class</span>` : ""}
          ${card.paused && !resolved
            ? `<span class="chip paused-badge">paused</span>` : ""}</div>
        ${card.bus && card.present_surfaces
          ? `<p class="mut">present surfaces: ${
              esc(card.present_surfaces.join(", ") || "none")}</p>`
          : ""}
        ${card.body ? `<div class="deck-body">${esc(card.body)}</div>` : ""}
        ${resolved
          ? `<div class="banner ok"><strong>${esc(resolvedWording(card))}.</strong>
             first answer wins; nothing more to do here.</div>`
          : `<p class="countdown" id="deck-countdown">${esc(cd.label)}</p>
             <div id="deck-banner">${answeredLocally
               ? `<div class="banner ok"><strong>answered — sent from
                  this phone.</strong> the daemon takes the first
                  answer; this card resolves as answered via phone.</div>`
               : ""}</div>
             ${card.bus && card.scheduled ? `
             <div class="seg">
               <button type="button" id="deck-veto">veto now</button>
               <button type="button" id="deck-escalate">
                 escalate to ask</button>
             </div>
             <p class="mut">a standing answer is scheduled;
             veto resolves no now, escalate cancels standing
             answers and asks every present surface.</p>` : ""}
             ${detailFields().map(fieldHtml).join("")}
             <p class="mut" id="deck-hint"></p>
             <button id="deck-submit" class="primary">
               ${card.kind === "dialogue" ? "send answers" : "send answer"}
             </button>`}
      </div>`;
    if (resolved) { stopTimers(); return; }
    bindDetailControls();
    refreshDetailState();
    if (disabled) setControlsDisabled(true);
  }

  function setControlsDisabled(disabled) {
    root.querySelectorAll("button, input, textarea")
      .forEach((el) => { el.disabled = disabled; });
  }

  function detailBanner(html, cls = "red") {
    const el = root.querySelector("#deck-banner");
    if (el) el.innerHTML = html ? `<div class="banner ${cls}">${html}</div>` : "";
  }

  // countdown tick + submit gating, without re-rendering (polls
  // and ticks must never clobber what oz is typing).
  function refreshDetailState() {
    if (!card || card.status !== "live") return;
    const cd = countdownState(card, Date.now());
    const cdEl = root.querySelector("#deck-countdown");
    if (cdEl) cdEl.textContent = cd.label;
    const submit = root.querySelector("#deck-submit");
    const hint = root.querySelector("#deck-hint");
    if (answeredLocally) {
      if (hint) hint.textContent = "answer sent from this phone — waiting for the card to resolve.";
      return;
    }
    if (cd.expired) {
      setControlsDisabled(true);
      detailBanner(`<strong>${esc(expiryWording(card))}</strong>`);
      if (hint) hint.textContent = "";
      return;
    }
    const errors = validateAnswers(card, answers);
    if (submit) submit.disabled = submitting || errors.length > 0;
    if (hint) {
      hint.textContent = errors.length
        ? `still needed: ${errors.join("; ")}`
        : "";
    }
  }

  function bindDetailControls() {
    root.querySelectorAll("[data-yno]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const id = btn.dataset.yno;
        const prev = answers[id] || {};
        answers[id] = {
          decision: btn.dataset.decision,
          other_kind: prev.other_kind || "yes-and",
          text: prev.text || "",
        };
        renderDetail(); // selection state is in the html; answers survive
        if (btn.dataset.decision === "other") {
          const text = root.querySelector(`[data-yno-text="${CSS.escape(id)}"]`);
          if (text) text.focus(); // focus pauses the timer
        }
      });
    });
    root.querySelectorAll("[data-yno-kind]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const id = btn.dataset.ynoKind;
        answers[id] = { ...(answers[id] || {}), other_kind: btn.dataset.kind };
        renderDetail();
        const text = root.querySelector(`[data-yno-text="${CSS.escape(id)}"]`);
        if (text) text.focus();
      });
    });
    root.querySelectorAll("[data-yno-text]").forEach((el) => {
      el.addEventListener("input", () => {
        const id = el.dataset.ynoText;
        answers[id] = { ...(answers[id] || {}), text: el.value };
        refreshDetailState();
      });
      el.addEventListener("focus", () => setPause(true));
      el.addEventListener("blur", () => setPause(false));
    });
    root.querySelectorAll("[data-text]").forEach((el) => {
      el.addEventListener("input", () => {
        answers[el.dataset.text] = el.value;
        refreshDetailState();
      });
    });
    root.querySelectorAll("[data-choice]").forEach((el) => {
      el.addEventListener("change", () => {
        answers[el.dataset.choice] = el.value;
        refreshDetailState();
      });
    });
    const submit = root.querySelector("#deck-submit");
    if (submit) submit.addEventListener("click", submitAnswer);
    const object = async (action) => {
      const { status: code } = await busFetch(
        `/cards/${encodeURIComponent(card.id)}/object`,
        { method: "POST", body: { action } });
      if (code === 401) { sessionExpired(); return; }
      const fresh = await fetchCard();
      if (fresh) { card = fresh; renderDetail(); }
      if (code !== 200) {
        detailBanner(`<strong>objection refused (${code}).</strong> ` +
          "objection needs a present surface; answering " +
          "explicitly still works.");
      }
    };
    const veto = root.querySelector("#deck-veto");
    if (veto) veto.addEventListener("click", () => object("veto"));
    const escalate = root.querySelector("#deck-escalate");
    if (escalate) {
      escalate.addEventListener("click", () => object("escalate"));
    }
  }

  async function submitAnswer() {
    if (submitting || answeredLocally || !card || card.status !== "live") return;
    if (countdownState(card, Date.now()).expired) { refreshDetailState(); return; }
    const errors = validateAnswers(card, answers);
    if (errors.length) { refreshDetailState(); return; }
    submitting = true;
    setControlsDisabled(true);
    const { status: code } = card.bus
      ? await busFetch(
          `/cards/${encodeURIComponent(card.id)}/answer`,
          { method: "POST",
            body: buildBusAnswerPayload(card, answers, authMethod) })
      : await deckFetch(
          `/cards/${encodeURIComponent(phoneId)}/answer`,
          { method: "POST", body: buildAnswerPayload(card, answers) });
    submitting = false;
    if (code === 200) {
      answeredLocally = true;
      detailBanner("<strong>answered — sent from this phone.</strong> " +
        "the daemon takes the first answer; this card resolves as " +
        "answered via phone.", "ok");
      setControlsDisabled(true);
      refreshDetailState();
      pollDetail(); // pick up the resolved state promptly
      return;
    }
    if (code === 401) { sessionExpired(); return; }
    if (code === 409) {
      // answered elsewhere, expired, or the card changed under us:
      // refetch and show the truth instead of arguing.
      const fresh = await fetchCard();
      if (fresh && fresh.status !== "live") { card = fresh; renderDetail(); return; }
      if (fresh) {
        card = fresh;
        renderDetail();
        detailBanner(countdownState(card, Date.now()).expired
          ? `<strong>${esc(expiryWording(card))}</strong>`
          : "<strong>the relay refused that answer (409)</strong> — " +
            "the card changed since it rendered. this is the current " +
            "card; your answers are kept, review and send again.");
        return;
      }
      detailBanner("<strong>already answered or expired (409).</strong> " +
        "first answer wins; check the card list for how it resolved.");
      setControlsDisabled(true);
      return;
    }
    if (code === 404) {
      detailBanner("<strong>this card is gone (404)</strong> — expired, " +
        "already collected, or the relay restarted. nothing was sent " +
        "from this tap; desktop state is the truth.");
      setControlsDisabled(true);
      return;
    }
    detailBanner(relayProblem(code) + " your answers are kept; send again.");
    setControlsDisabled(false);
    refreshDetailState();
  }

  async function fetchCard() {
    const bus = await busFetch(
      `/cards/${encodeURIComponent(phoneId)}`);
    if (bus.status === 401) { sessionExpired(); return null; }
    if (bus.status === 200 && bus.body && bus.body.card) {
      return normalizeBusCard(bus.body.card);
    }
    const { status: code, body } = await deckFetch(
      `/cards/${encodeURIComponent(phoneId)}`);
    if (code === 401) { sessionExpired(); return null; }
    if (code === 200 && body && body.card) return body.card;
    return null;
  }

  async function pollDetail() {
    if (document.hidden || submitting) return;
    const fresh = await fetchCard();
    if (!fresh) return;
    const changed = !card
      || fresh.card_hash !== card.card_hash
      || fresh.status !== card.status
      || !!fresh.paused !== !!card.paused
      || fresh.expires_at !== card.expires_at;
    card = fresh;
    if (changed) renderDetail();
    else refreshDetailState();
  }

  async function loadDetail() {
    root.innerHTML = `<div class="card"><h2>deck card</h2>
      <p class="mut">fetching card…</p></div>`;
    const bus = await busFetch(
      `/cards/${encodeURIComponent(phoneId)}`);
    if (bus.status === 401) { sessionExpired(); return; }
    if (bus.status === 200 && bus.body && bus.body.card) {
      card = normalizeBusCard(bus.body.card);
      renderDetail();
      if (card.status === "live") startPolling();
      return;
    }
    const { status: code, body } = await deckFetch(
      `/cards/${encodeURIComponent(phoneId)}`);
    if (code === 401) { sessionExpired(); return; }
    if (code === 404) {
      root.innerHTML = `<p><a class="deck-back" href="/">← all deck cards</a></p>
        <div class="banner red"><strong>this card is gone.</strong>
        it expired, was already collected, or the relay restarted.
        if it still matters, tacitus re-asks; desktop state is the
        truth.</div>`;
      return;
    }
    if (code !== 200 || !body || !body.card) {
      root.innerHTML = `<p><a class="deck-back" href="/">← all deck cards</a></p>
        <div class="banner red">${relayProblem(code === 200 ? 502 : code)}</div>`;
      startPolling(); // relay may come back; keep trying quietly
      return;
    }
    card = body.card;
    renderDetail();
    if (card.status === "live") startPolling();
  }

  // --- polling ---------------------------------------------------------------

  function startPolling() {
    stopTimers();
    pollTimer = setInterval(() => {
      if (document.hidden) return; // hidden surface does not poll (or pause)
      if (mode === "detail") pollDetail();
      else loadList();
    }, POLL_MS);
    tickTimer = setInterval(() => {
      if (document.hidden) return;
      if (mode === "detail") { refreshDetailState(); return; }
      root.querySelectorAll("[data-deck-countdown]").forEach((el) => {
        el.textContent = countdownState({
          kind: el.dataset.kind, policy: el.dataset.policy,
          expires_at: el.dataset.expires,
          paused: el.dataset.paused === "1",
        }, Date.now()).label;
      });
    }, 1000);
  }

  document.addEventListener("visibilitychange", () => {
    sendPresence();
    if (document.hidden || !pollTimer) return;
    if (mode === "detail") pollDetail();
    else loadList();
  });

  function load() {
    registerPhoneSurface();
    if (mode === "detail") {
      loadDetail();
    } else {
      loadList();
      startPolling();
    }
  }

  if (sessionUsable(token, tokenExp, Date.now())) load();
  else if (token) sessionExpired();
  else renderLogin();
}
