// deck card pure logic: countdown/expiry wording, required
// validation and answer payload building mirroring desktop
// laplaya-core Dialogue.cs, resolved-surface wording, session
// expiry. imports the shipped module directly (dom half only
// runs from initDeck, which tests never call).
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  parsePolicy, fmtDuration, countdownState, expiryWording,
  validateAnswers, buildAnswerPayload, resolvedWording,
  partitionCards, normalizeExpMs, sessionUsable, APPROVAL_KEY,
  normalizeBusCard, scheduledLabel, parseStanding,
  formatStanding, buildBusAnswerPayload,
  passkeyLoginOptions, passkeyRegisterOptions,
  buildPasskeyAssertion, buildPasskeyRegistration,
  b64urlEncodeBytes, b64urlDecodeBytes, PASSKEY_RP_ID,
  deckLoginHtml, deckLoginPasskeyHtml,
} from "../assets/deck.js";

const NOW = Date.parse("2026-12-16T23:30:00Z");
const inSecs = (s) => new Date(NOW + s * 1000).toISOString();

const approvalCard = (over = {}) => ({
  phone_id: "abc123", kind: "approval", title: "mcp request: hub-update",
  body: "update the hub", fields: [], policy: "veto:120",
  approval_class: "hub.update", expires_at: inSecs(107),
  card_hash: "deadbeef", status: "live", via: null, decision: null,
  paused: false, ...over,
});
const dialogueCard = (over = {}) => ({
  phone_id: "def456", kind: "dialogue", title: "quick question",
  body: "", policy: null, approval_class: null,
  expires_at: inSecs(300), card_hash: "cafe", status: "live",
  via: null, decision: null, paused: false,
  fields: [
    { id: "name", label: "what should i call it?", type: "text", required: true },
    { id: "pick", label: "which one?", type: "choice", options: ["a", "b"], required: true },
    { id: "note", label: "note", type: "text", required: false },
    { id: "go", label: "proceed?", type: "yes-no-other", required: false },
  ],
  ...over,
});

test("parsePolicy: ask/veto/always/absent/garbage", () => {
  assert.deepEqual(parsePolicy("veto:120"), { mode: "veto", secs: 120 });
  assert.deepEqual(parsePolicy("ask:180"), { mode: "ask", secs: 180 });
  assert.deepEqual(parsePolicy("always"), { mode: "always", secs: null });
  assert.deepEqual(parsePolicy(null), { mode: null, secs: null });
  assert.deepEqual(parsePolicy("yolo:5"), { mode: null, secs: 5 });
});

test("fmtDuration", () => {
  assert.equal(fmtDuration(42), "42s");
  assert.equal(fmtDuration(107), "1m 47s");
  assert.equal(fmtDuration(3600), "1h 00m");
  assert.equal(fmtDuration(3900), "1h 05m");
});

test("countdown: veto says silence auto-approves, ask says timeout denies", () => {
  const veto = countdownState(approvalCard(), NOW);
  assert.equal(veto.label, "auto-approves in 1m 47s unless vetoed");
  assert.equal(veto.expired, false);
  const ask = countdownState(approvalCard({ policy: "ask:180", expires_at: inSecs(42) }), NOW);
  assert.equal(ask.label, "expires in 42s · timeout denies");
  const dialogue = countdownState(dialogueCard({ expires_at: inSecs(42) }), NOW);
  assert.equal(dialogue.label, "expires in 42s · timeout reports no answer");
});

test("countdown: expiry, and paused never locally expires", () => {
  const lapsed = countdownState(approvalCard({ expires_at: inSecs(-5) }), NOW);
  assert.equal(lapsed.expired, true);
  assert.equal(lapsed.label, "veto window lapsed");
  const expiredAsk = countdownState(
    approvalCard({ policy: "ask:180", expires_at: inSecs(-5) }), NOW);
  assert.equal(expiredAsk.expired, true);
  assert.equal(expiredAsk.label, "expired");
  // timer held while typing: expires_at passing is not expiry
  const paused = countdownState(
    approvalCard({ expires_at: inSecs(-5), paused: true }), NOW);
  assert.equal(paused.expired, false);
  assert.match(paused.label, /^paused — timer held/);
  const pausedAt = countdownState(approvalCard({ paused: true }), NOW);
  assert.equal(pausedAt.label, "paused — timer held at 1m 47s");
  const noExpiry = countdownState(approvalCard({ expires_at: null }), NOW);
  assert.equal(noExpiry.expired, false);
  assert.equal(noExpiry.label, "");
});

test("expiryWording: veto/ask/dialogue are not dressed as each other", () => {
  assert.match(expiryWording(approvalCard()), /silence auto-approves/);
  assert.match(expiryWording(approvalCard({ policy: "ask:180" })),
    /silence denied/);
  assert.match(expiryWording(dialogueCard()), /reports no answer/);
});

test("validate: approval with no fields needs the reserved decision", () => {
  const card = approvalCard();
  assert.deepEqual(validateAnswers(card, {}), ["pick yes, no, or other"]);
  assert.deepEqual(validateAnswers(card, { [APPROVAL_KEY]: { decision: "yes" } }), []);
  assert.deepEqual(validateAnswers(card, { [APPROVAL_KEY]: { decision: "no" } }), []);
  assert.match(validateAnswers(card,
    { [APPROVAL_KEY]: { decision: "other", other_kind: "yes-and", text: "  " } })[0],
    /other needs its text/);
  assert.match(validateAnswers(card,
    { [APPROVAL_KEY]: { decision: "other", text: "do x" } })[0],
    /other needs yes-and or no-instead/);
  assert.deepEqual(validateAnswers(card,
    { [APPROVAL_KEY]: { decision: "other", other_kind: "no-instead", text: "do x" } }), []);
});

test("validate: approval decision field mandatory even if not required", () => {
  const card = approvalCard({
    fields: [{ id: "decision", label: "approve?", type: "yes-no-other", required: false }],
  });
  assert.match(validateAnswers(card, {})[0], /pick yes, no, or other/);
  assert.deepEqual(validateAnswers(card, { decision: { decision: "yes" } }), []);
});

test("validate: dialogue required text/choice, choice must be an option", () => {
  const card = dialogueCard();
  const errors = validateAnswers(card, {});
  assert.equal(errors.length, 2);
  assert.match(errors[0], /"what should i call it\?" is required/);
  assert.match(errors[1], /"which one\?" is required/);
  assert.match(validateAnswers(card, { name: "x", pick: "zzz" })[0],
    /not one of the options/);
  // optional fields may stay empty; optional yno may stay unpicked
  assert.deepEqual(validateAnswers(card, { name: "x", pick: "a" }), []);
  // but a picked other still needs kind + text
  assert.equal(validateAnswers(card, {
    name: "x", pick: "a", go: { decision: "other" },
  }).length, 2);
});

test("payload: fieldless approval mirrors desktop buildApprovalAnswerArgs", () => {
  const card = approvalCard();
  assert.deepEqual(
    buildAnswerPayload(card, { [APPROVAL_KEY]: { decision: "yes" } }),
    { card_hash: "deadbeef", decision: "yes", other_kind: null, text: null, answers: {} });
  assert.deepEqual(
    buildAnswerPayload(card, {
      [APPROVAL_KEY]: { decision: "other", other_kind: "no-instead", text: "  later  " },
    }),
    { card_hash: "deadbeef", decision: "other", other_kind: "no-instead",
      text: "later", answers: {} });
});

test("payload: approval with synthesized field carries it in answers too", () => {
  const card = approvalCard({
    fields: [{ id: "decision", label: "approve?", type: "yes-no-other", required: true }],
  });
  const payload = buildAnswerPayload(card, {
    decision: { decision: "other", other_kind: "yes-and", text: "and log it" },
  });
  assert.equal(payload.decision, "other");
  assert.equal(payload.other_kind, "yes-and");
  assert.equal(payload.text, "and log it");
  assert.deepEqual(payload.answers, {
    decision: { decision: "other", other_kind: "yes-and", text: "and log it" },
  });
});

test("payload: dialogue trims, omits unanswered optional, governing yno mirrors up", () => {
  const card = dialogueCard();
  const payload = buildAnswerPayload(card, {
    name: "  pond  ", pick: "b", note: "   ",
    go: { decision: "no" },
  });
  assert.equal(payload.decision, "no");
  assert.equal(payload.other_kind, null);
  assert.deepEqual(payload.answers, {
    name: "pond", pick: "b",
    go: { decision: "no", other_kind: null, text: null },
  });
});

test("payload: pure extraction dialogue sends decision yes = submitted", () => {
  const card = dialogueCard({
    fields: [{ id: "name", label: "name?", type: "text", required: true }],
  });
  const payload = buildAnswerPayload(card, { name: "pond" });
  assert.equal(payload.decision, "yes");
  assert.deepEqual(payload.answers, { name: "pond" });
  assert.equal(payload.card_hash, "cafe");
});

test("resolvedWording names the answering surface", () => {
  const resolved = (over) => approvalCard({ status: "resolved", ...over });
  assert.equal(resolvedWording(resolved({ via: "phone", decision: "yes" })),
    "answered on this phone — approved");
  assert.equal(resolvedWording(resolved({ via: "phone", decision: "other" })),
    "answered on this phone — other");
  assert.equal(resolvedWording(resolved({ via: "wpf", decision: "no" })),
    "answered on desktop — denied");
  assert.equal(resolvedWording(resolved({ via: "keybind", decision: "yes" })),
    "answered on desktop — approved");
  assert.equal(resolvedWording(resolved({ via: "veto-window", decision: "auto-approved" })),
    "veto window lapsed — auto-approved");
  assert.equal(resolvedWording(resolved({ via: "timeout", decision: "timeout" })),
    "timed out — denied by silence");
  assert.equal(resolvedWording(dialogueCard({
    status: "resolved", via: "timeout", decision: "timeout",
  })), "timed out — no answer sent");
  assert.equal(resolvedWording(dialogueCard({
    status: "resolved", via: "phone", decision: "yes",
  })), "answered on this phone");
  assert.equal(resolvedWording(resolved({ via: "always", decision: "auto-approved" })),
    "auto-approved by policy");
  assert.equal(resolvedWording(resolved({ via: null, decision: null })), "resolved");
});

test("partitionCards: pending soonest-expiry first, resolved keep relay order", () => {
  const { pending, resolved } = partitionCards([
    approvalCard({ phone_id: "late", expires_at: inSecs(600) }),
    approvalCard({ phone_id: "done1", status: "resolved" }),
    approvalCard({ phone_id: "soon", expires_at: inSecs(30) }),
    approvalCard({ phone_id: "done2", status: "resolved" }),
    approvalCard({ phone_id: "noexp", expires_at: null }),
  ]);
  assert.deepEqual(pending.map((c) => c.phone_id), ["soon", "late", "noexp"]);
  assert.deepEqual(resolved.map((c) => c.phone_id), ["done1", "done2"]);
  assert.deepEqual(partitionCards(null), { pending: [], resolved: [] });
});

test("session expiry: epoch secs/ms/iso, missing exp trusts token until 401", () => {
  assert.equal(normalizeExpMs(NOW / 1000), NOW);
  assert.equal(normalizeExpMs(NOW), NOW);
  assert.equal(normalizeExpMs(new Date(NOW).toISOString()), NOW);
  assert.equal(normalizeExpMs(null), null);
  assert.equal(normalizeExpMs("whenever"), null);
  assert.equal(sessionUsable("tok", NOW / 1000 + 600, NOW), true);
  assert.equal(sessionUsable("tok", NOW / 1000 - 600, NOW), false);
  assert.equal(sessionUsable("tok", null, NOW), true);
  assert.equal(sessionUsable("", NOW / 1000 + 600, NOW), false);
  assert.equal(sessionUsable(null, null, NOW), false);
});

// --- card bus (phases 1-2) ------------------------------------------------

test("normalizeBusCard: pending renders live, via from resolution", () => {
  const pending = normalizeBusCard({
    id: "cmd-1", state: "pending", class: "hub.update",
    scheduled: { surface: "desktop", decision: "yes" },
  });
  assert.equal(pending.status, "live");
  assert.equal(pending.bus, true);
  assert.equal(pending.approval_class, "hub.update");
  const resolved = normalizeBusCard({
    id: "cmd-1", state: "resolved",
    resolution: { decision: "yes", answered_via: "auto:desktop" },
  });
  assert.equal(resolved.status, "resolved");
  assert.equal(resolved.via, "auto:desktop");
  assert.equal(resolved.decision, "yes");
});

test("scheduledLabel: standing answer + objection wording", () => {
  const card = { scheduled: {
    surface: "desktop", decision: "yes", at: inSecs(120) } };
  assert.equal(scheduledLabel(card, NOW),
    "auto-approves in 2m 00s (desktop standing answer) " +
    "unless vetoed or escalated");
  const no = { scheduled: {
    surface: "phone", decision: "no", at: inSecs(30) } };
  assert.match(scheduledLabel(no, NOW), /^auto-denies in 30s/);
  assert.equal(scheduledLabel({}, NOW), "");
  // countdown uses the scheduled label on bus cards
  const cd = countdownState(approvalCard({
    policy: null, scheduled: card.scheduled }), NOW);
  assert.match(cd.label, /^auto-approves in 2m 00s/);
});

test("standing parse/format: invalid fails closed to ask", () => {
  assert.deepEqual(parseStanding("auto-yes:120"),
    { mode: "auto-yes", secs: 120 });
  assert.deepEqual(parseStanding("ignore"), { mode: "ignore", secs: 30 });
  assert.deepEqual(parseStanding("yolo"), { mode: "ask", secs: 30 });
  assert.equal(formatStanding("auto-no", 45), "auto-no:45");
  assert.equal(formatStanding("ask", 45), "ask");
  assert.equal(formatStanding("auto-yes", 99999), "auto-yes:3600");
});

test("buildBusAnswerPayload: hash-bound signed structure, null signature", () => {
  const card = approvalCard({ id: "cmd-9" });
  const payload = buildBusAnswerPayload(card, {
    [APPROVAL_KEY]: { decision: "yes" },
  });
  assert.equal(payload.decision, "yes");
  assert.equal(payload.card_hash, "deadbeef");
  assert.deepEqual(payload.signed_answer, {
    card_id: "cmd-9", card_hash: "deadbeef", decision: "yes",
    surface: "phone", auth_method: "passcode-session",
    signature: null,
  });
});

test("resolvedWording: bus mechanisms named honestly", () => {
  assert.match(resolvedWording({ via: "global-allow", decision: "yes" }),
    /globally allowed/);
  assert.match(resolvedWording({ via: "auto:desktop", decision: "yes" }),
    /auto-approved by desktop standing answer/);
  assert.match(resolvedWording({ via: "auto:phone", decision: "no" }),
    /auto-denied by phone standing answer/);
  assert.match(resolvedWording({ via: "veto:phone", decision: "no" }),
    /vetoed on phone/);
});

test("buildBusAnswerPayload: passkey session names itself, still unsigned", () => {
  const card = approvalCard({ id: "cmd-9" });
  const answers = { [APPROVAL_KEY]: { decision: "yes" } };
  const payload = buildBusAnswerPayload(card, answers, "passkey-session");
  assert.equal(payload.signed_answer.auth_method, "passkey-session");
  assert.equal(payload.signed_answer.signature, null);
  // unknown methods fail closed to passcode-session
  assert.equal(
    buildBusAnswerPayload(card, answers, "whatever")
      .signed_answer.auth_method,
    "passcode-session");
});

test("passkey options: rp, UV required, allow/exclude credentials", () => {
  const challengeBody = {
    challenge: b64urlEncodeBytes(new Uint8Array(32).fill(7)),
    rp_id: PASSKEY_RP_ID,
    allow_credentials: [b64urlEncodeBytes(new Uint8Array([1, 2, 3]))],
    exclude_credentials: [b64urlEncodeBytes(new Uint8Array([1, 2, 3]))],
  };
  const login = passkeyLoginOptions(challengeBody);
  assert.equal(login.rpId, "approve.casuconsulto.click");
  assert.equal(login.userVerification, "required");
  assert.deepEqual([...login.challenge], Array(32).fill(7));
  assert.equal(login.allowCredentials.length, 1);
  assert.deepEqual([...login.allowCredentials[0].id], [1, 2, 3]);
  // oz dec 20 shared-auth shape: transports preserved on every
  // descriptor so desktop offers cross-device qr (hybrid)
  assert.deepEqual(login.allowCredentials[0].transports,
    ["internal", "hybrid"]);

  const register = passkeyRegisterOptions(challengeBody);
  assert.equal(register.rp.id, "approve.casuconsulto.click");
  assert.equal(register.attestation, "none");
  assert.equal(register.authenticatorSelection.userVerification,
    "required");
  // residentKey required, not preferred: discoverable/synced,
  // one credential everywhere, no per-device copy
  assert.equal(register.authenticatorSelection.residentKey, "required");
  assert.equal(
    register.authenticatorSelection.authenticatorAttachment, undefined);
  assert.deepEqual(register.pubKeyCredParams.map((p) => p.alg),
    [-7, -8, -257]);
  assert.equal(register.excludeCredentials.length, 1);
  assert.deepEqual(register.excludeCredentials[0].transports,
    ["internal", "hybrid"]);
  // bitwarden entry must say approve, not dashboard (dec 18)
  assert.equal(register.user.displayName, "oz (approve login)");
  assert.equal(new TextDecoder().decode(register.user.id),
    "oz-approve");
});

test("passkey payload builders: b64url assertion + registration", () => {
  const cred = {
    rawId: new Uint8Array([9, 8, 7]).buffer,
    response: {
      authenticatorData: new Uint8Array([1]).buffer,
      clientDataJSON: new Uint8Array([2]).buffer,
      signature: new Uint8Array([3]).buffer,
      attestationObject: new Uint8Array([4]).buffer,
    },
  };
  assert.deepEqual(buildPasskeyAssertion(cred), {
    credential_id: b64urlEncodeBytes(new Uint8Array([9, 8, 7])),
    authenticator_data: b64urlEncodeBytes(new Uint8Array([1])),
    client_data_json: b64urlEncodeBytes(new Uint8Array([2])),
    signature: b64urlEncodeBytes(new Uint8Array([3])),
  });
  const registration = buildPasskeyRegistration(cred, "approve passkey");
  assert.equal(registration.attestation_object,
    b64urlEncodeBytes(new Uint8Array([4])));
  assert.equal(registration.label, "approve passkey");
  // no getTransports on this mock: sends none, never invents
  assert.deepEqual(registration.transports, []);
  // transports preserved end to end when the authenticator says
  const withTransports = buildPasskeyRegistration({
    rawId: cred.rawId,
    response: { ...cred.response,
      getTransports: () => ["internal", "hybrid", 42, ""] },
  }, "approve passkey");
  assert.deepEqual(withTransports.transports, ["internal", "hybrid"]);
  const throwing = buildPasskeyRegistration({
    rawId: cred.rawId,
    response: { ...cred.response,
      getTransports: () => { throw new Error("nope"); } },
  }, "approve passkey");
  assert.deepEqual(throwing.transports, []);
  // round trip
  assert.deepEqual(
    [...b64urlDecodeBytes(b64urlEncodeBytes(new Uint8Array([255, 0, 128])))],
    [255, 0, 128]);
});

// dec 18 auth trap: passkey button primary on top + failure
// re-render wiping the typed passcode read as "passcode stopped
// working". pin the fixed shape.
test("login: passcode form first/primary, passkey secondary", () => {
  const html = deckLoginHtml({ passkeyState: "registered" });
  const formAt = html.indexOf('id="deck-login-form"');
  const passkeyAt = html.indexOf('id="deck-passkey-login-btn"');
  assert.ok(formAt !== -1 && passkeyAt !== -1 && formAt < passkeyAt);
  // passcode submit is the primary button; enter submits the form
  assert.match(html, /<button id="deck-login-btn" class="primary"\s+type="submit">log in with passcode<\/button>/);
  // passkey button is not primary and cannot submit the form
  assert.match(html, /<button id="deck-passkey-login-btn" type="button">/);
  assert.doesNotMatch(html, /deck-passkey-login-btn" class="primary"/);
  assert.match(html, /approve passcode/);
  assert.doesNotMatch(html, /dashboard passcode/);
});

test("login: unregistered passkey is an enabled register path", () => {
  // dec 18 evening: greyed-out read as broken; login registry
  // was genuinely empty. later dec 18: the inverse conflation —
  // a login passkey saved here was used to sign an ssh proposal
  // and refused as unenrolled. labels must name both registries.
  const html = deckLoginHtml({ passkeyState: "unregistered" });
  assert.match(html,
    /<button id="deck-passkey-register-btn" type="button">/);
  assert.doesNotMatch(html, /deck-passkey-register-btn"[^>]*disabled/);
  assert.match(html, /no approve login passkey registered yet/);
  assert.match(html, /local-agent proposal-signing approver/);
  assert.match(html, /signs nothing/);
  // passcode form still fully present and submittable
  assert.match(html, /type="submit">log in with passcode/);
  assert.match(deckLoginPasskeyHtml("unsupported"), /disabled/);
  assert.match(deckLoginPasskeyHtml("unsupported"),
    /no passkey support in this browser/);
});

test("login: typed passcode preserved (attr-escaped) on re-render", () => {
  const html = deckLoginHtml({
    message: "<strong>passkey refused.</strong>",
    passkeyState: "registered",
    passcodeValue: '12"34<5',
  });
  assert.match(html, /value="12&quot;34&lt;5"/);
  assert.match(html, /banner red/);
});
