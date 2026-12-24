// error text for the approve page (phase 2b.1 slice C).
//
// three failure families, three different sentences, because they need
// three different next moves:
//   1. the thing is GONE (relay 404): expired, relay restarted and
//      forgot it, or already answered and collected. retrying the same
//      link/code can never work; the fix is a fresh proposal/ceremony.
//   2. the relay refused/errored some other way (5xx, other 4xx), or
//      couldn't be reached at all (status 0 = fetch threw). the thing
//      may still exist; retry can work.
//   3. the passkey ceremony failed on the phone. the relay never saw
//      anything; nothing was signed.
// the old text collapsed all of these into "relay refused the answer",
// which told oz neither what happened nor what to do next.
//
// pure functions returning banner html (status codes are the only
// interpolated values, and they are numbers). loaded by the page and
// by node tests.
import { normalizeEnrollCode } from "./canonical.js";

// notify one-time codes normalize exactly like enrollment codes
// (lowercase, dashes/spaces stripped) so the cli can print either
// form and oz can type either form.
export const normalizeNotifyCode = normalizeEnrollCode;

// tagged error for relay-side failures so catch blocks never mislabel
// them as passkey ceremony failures.
export class RelayRefusal extends Error {
  constructor(html) {
    super(html.replace(/<[^>]+>/g, ""));
    this.name = "RelayRefusal";
    this.html = html;
  }
}

const gone = (what, fix) =>
  `<strong>${what} is gone.</strong> it expired, the relay restarted ` +
  `and forgot it, or it was already answered and collected. ${fix}`;

const unreachable = (consequence) =>
  `<strong>couldn't reach the relay.</strong> network failure — check ` +
  `the connection and try again. ${consequence}`;

const relayError = (status, consequence) =>
  `<strong>relay error (http ${status}).</strong> the mailbox refused ` +
  `for a reason that isn't expiry, so this may work on retry. ` +
  `${consequence} if it keeps happening, tell tacitus the http code.`;

// kind: proposal-load | proposal-answer | update-load |
//       update-answer | enrollment-load |
//       enrollment-answer | enrollment-lookup | revocation |
//       notify-vapid | notify-subscribe | queue-load |
//       cap-override
// status: http status, 0 for network failure. returns banner html.
export function relayErrorHtml(kind, status) {
  if (status === 0) {
    switch (kind) {
      case "proposal-load":
        return unreachable("the proposal may still be live; reload to retry.");
      case "proposal-answer":
        return unreachable("your signed answer was not stored and " +
          "nothing was granted by it; tap again while the proposal lives.");
      case "update-load":
        return unreachable("the update proposal may still be live; reload to retry.");
      case "update-answer":
        return unreachable("your signed answer was not stored and " +
          "nothing was updated by it; tap again while the proposal lives.");
      case "enrollment-load":
        return unreachable("the ceremony may still be live; reload to retry.");
      case "enrollment-answer":
        return unreachable("the registration was not stored, so the key " +
          "cannot approve anything yet; submit again while the ceremony lives.");
      case "enrollment-lookup":
        return unreachable("the ceremony may still be live; try the code again.");
      case "revocation":
        return unreachable("the revoke-all was not stored, so live grants " +
          "are still live until they expire on their own clocks; tap again.");
      case "notify-vapid":
      case "notify-subscribe":
        return unreachable("notifications were not enabled; approving " +
          "proposals is unaffected.");
      case "queue-load":
        return unreachable("the proposal queue could not be loaded; " +
          "nothing was changed and no override was signed.");
      case "cap-override":
        return unreachable("your signed cap override was not stored, " +
          "so nothing was admitted and the ssh cap is unchanged; " +
          "tap again while the queued proposal waits.");
      default:
        return unreachable("");
    }
  }
  if (status === 404) {
    switch (kind) {
      case "proposal-load":
        return gone("that proposal",
          "proposals live 5 minutes. nothing to sign here — re-ask " +
          "tacitus in chat for a fresh proposal.");
      case "proposal-answer":
        return `<strong>signed, but the proposal is gone.</strong> it ` +
          `expired, the relay restarted, or it was already answered and ` +
          `collected before your answer landed — the signature had ` +
          `nowhere to go and nothing was granted by it. re-ask tacitus ` +
          `in chat for a fresh proposal.`;
      case "update-load":
        return gone("that update proposal",
          "proposals live 5 minutes. nothing to sign here — re-ask " +
          "tacitus in chat for a fresh update proposal.");
      case "update-answer":
        return `<strong>signed, but the update proposal is gone.</strong> it ` +
          `expired, the relay restarted, or it was already answered and ` +
          `collected before your answer landed — the signature had ` +
          `nowhere to go and nothing was updated by it. re-ask tacitus ` +
          `in chat for a fresh update proposal.`;
      case "enrollment-load":
        return gone("that enrollment ceremony",
          "ceremonies live 5 minutes. start a fresh approver " +
          "enrollment in the elevated local cli " +
          "(<code>local-agent approve enroll</code>) and open " +
          "the new link.");
      case "enrollment-answer":
        return `<strong>approver passkey created, but the ceremony is gone.</strong> ` +
          `it expired, the relay restarted, or it was already answered ` +
          `and collected — the registration never landed in ` +
          `approvers.json, so this key cannot approve anything. ` +
          `start a fresh enrollment in the elevated local cli; ` +
          `the orphan passkey in the authenticator is inert ` +
          `and can be deleted.`;
      case "enrollment-lookup":
        return `<strong>no open approver enrollment for that code.</strong> either ` +
          `the code was mistyped, or the ceremony expired (5 minutes), ` +
          `the relay restarted, or it was already answered and collected. ` +
          `check the cli window; if the code is right, start a fresh ` +
          `ceremony with <code>local-agent approve enroll</code>. ` +
          `(this code enrolls a proposal-signing approver; the ` +
          `approve login passkey registers in deck cards instead.)`;
      case "revocation":
        return `<strong>relay has no revocation mailbox (http 404).</strong> ` +
          `the signed revoke-all was not stored, so live grants are still ` +
          `live until they expire on their own clocks. tell tacitus — ` +
          `the relay may be an older build.`;
      case "notify-vapid":
        return `<strong>notifications not available yet.</strong> the relay ` +
          `doesn't serve push keys yet, so there is no doorbell to enable. ` +
          `approving proposals is unaffected — tacitus still sends the link in chat.`;
      case "queue-load":
        return `<strong>no queue state for that node (http 404).</strong> ` +
          `the relay/agent does not publish a proposal queue yet (older ` +
          `agent), or the node id is wrong. nothing to override from ` +
          `absent data; proposals still sign as before.`;
      case "cap-override":
        return `<strong>relay has no cap-override mailbox (http 404).</strong> ` +
          `the signed override was not stored, so nothing was admitted ` +
          `and the ssh cap is unchanged. tell tacitus — the relay may ` +
          `be an older build.`;
      case "notify-subscribe":
        return `<strong>that code didn't work.</strong> it is invalid or ` +
          `expired (or the relay restarted and forgot it). get a fresh ` +
          `one with <code>local-agent approve notify-code</code> and tap ` +
          `again — this device's subscription is kept, only the code ` +
          `needs replacing.`;
      default:
        return gone("that", "");
    }
  }
  switch (kind) {
    case "proposal-load":
      return relayError(status, "the proposal may still be live; reload to retry.");
    case "proposal-answer":
      return relayError(status, "your signed answer was not stored and " +
        "nothing was granted by it.");
    case "update-load":
      return relayError(status, "the update proposal may still be live; reload to retry.");
    case "update-answer":
      return relayError(status, "your signed answer was not stored and " +
        "nothing was updated by it.");
    case "enrollment-load":
      return relayError(status, "the ceremony may still be live; reload to retry.");
    case "enrollment-answer":
      return relayError(status, "the registration was not stored, so the " +
        "key cannot approve anything yet.");
    case "enrollment-lookup":
      return relayError(status, "the ceremony may still be live; try the code again.");
    case "revocation":
      return relayError(status, "the revoke-all was not stored, so live " +
        "grants are still live until they expire on their own clocks.");
    case "notify-vapid":
      return `<strong>notifications not available yet.</strong> the relay ` +
        `answered http ${status} for its push key. approving proposals ` +
        `is unaffected.`;
    case "notify-subscribe":
      return relayError(status, "notifications were not enabled; " +
        "approving proposals is unaffected.");
    case "queue-load":
      return relayError(status, "the proposal queue could not be " +
        "loaded; nothing was changed.");
    case "cap-override":
      return relayError(status, "your signed cap override was not " +
        "stored, so nothing was admitted and the ssh cap is unchanged.");
    default:
      return relayError(status, "");
  }
}

// passkey ceremony failures: the phone side, relay never involved.
// name/message come from the DOMException; message is escaped by the
// caller contract — this function escapes it itself.
const esc = (s) => String(s).replace(/[&<>"']/g,
  (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

export function ceremonyErrorHtml(err) {
  if (err instanceof RelayRefusal) return err.html;
  const name = err && err.name;
  if (name === "NotAllowedError" || name === "AbortError") {
    return "<strong>passkey ceremony cancelled or timed out.</strong> " +
      "nothing was signed and nothing reached the relay — tap again when ready. " +
      "if the prompt offered no key at all on this phone, the enrolled " +
      "credential may be desktop platform-bound (e.g. windows hello): " +
      "this phone cannot detect it, and one enrollment on the phone " +
      "(or in a synced authenticator) is what makes it work here.";
  }
  if (name === "InvalidStateError") {
    return "<strong>passkey ceremony refused (invalid state).</strong> " +
      "this key may already be registered, or no matching credential " +
      "exists on this device. nothing was signed; the relay never saw " +
      "an answer.";
  }
  if (name === "SecurityError") {
    return "<strong>passkey ceremony refused (security).</strong> the " +
      "browser would not run webauthn for this origin/rp. nothing was " +
      "signed. tell tacitus — this is a page or deployment bug, not expiry.";
  }
  if (name === "NotSupportedError") {
    return "<strong>passkey ceremony unsupported.</strong> this browser " +
      "or authenticator cannot do what the page asked. nothing was signed.";
  }
  return "<strong>passkey ceremony failed</strong> (" +
    esc(name || "error") + ": " + esc((err && err.message) || err) +
    "). nothing was signed and the relay never saw an answer — this is " +
    "the phone side, not expiry.";
}
