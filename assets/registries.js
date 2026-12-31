// the two trust domains behind this one origin. the dec 18 2026
// conflation incident (oz saved a Bitwarden passkey through the
// approve interface, granted an ssh proposal with it, and the
// laptop refused "assertion from an unenrolled key" — the saved
// key had landed in the then-login registry, not the approver
// one) is why the ui names which domain each surface touches.
// unified-auth slice 2 retired that login registry; the split
// now is:
//
//   unified-auth IdP session — auth.casuconsulto.click, client
//     approve. login is a top-level navigation through the
//     casu-mcp backend (code+PKCE; this static pwa holds no
//     client secret) and the session bearer returns in the url
//     fragment. opens the approve session: deck cards, card-bus
//     settings, approval history, notification setup. signs
//     NOTHING. there is no approve passcode and no approve-login
//     passkey anymore.
//
//   local-agent proposal-signing approver — laptop registry
//     (approvers.json beside the agent config on the lenovo).
//     the only keys that can sign grant/update/exec/ssh
//     proposals and revoke-all. enrollment is a local ceremony:
//     elevated cli one-time code + fingerprint confirmation at
//     the machine. never remote, never session-gated — the
//     laptop pins the public key, the relay cannot add one.
//
// an IdP session cannot sign proposals and an approver cannot
// log in here. proposal ceremonies pass allowCredentials from
// the agent payload (approver_credential_ids) so no other
// credential in the authenticator is offered for signing.
//
// approver passkey shape (oz dec 20 2026 shared-auth audit:
// resident key required, transports [internal, hybrid] preserved
// end to end, no per-device enrollment copy): enrollment uses
// residentKey "required" and every credential descriptor this
// page builds carries transports [internal, hybrid], so a
// desktop ceremony can offer the cross-device (qr / phone) path
// instead of only this-device. rp is the deliberate exception:
// approver rp stays approve.casuconsulto.click, NOT the apex.
// local-agent webauthn.go pins the narrow rp and its tests
// refuse an apex rpIdHash: with the apex, any sibling subdomain
// could drive a signing ceremony and phish a signature over
// attacker-chosen challenge bytes. moving it would weaken the
// trust root and orphan every enrolled approver. residentKey
// required does not weaken it either: discoverable is not
// synced — backup eligibility is the authenticator's choice, no
// authenticatorAttachment restriction exists today (a synced
// Bitwarden approver is already an allowed enrollment), and
// the verifier does not check the BE/BS backup flags. forcing
// platform attachment would be a new, tighter policy that
// breaks that enrollment path; it is oz's call to make
// explicitly, not a silent shape fix.
export const PASSKEY_TRANSPORTS = ["internal", "hybrid"];

// one wording for the device-bound trap, reused wherever a
// signing ceremony can come up empty on this device: an approver
// made in a desktop platform authenticator is not synced, not
// detectable from the phone, and no page setting moves it. the
// fix is one enrollment in an authenticator this device can
// reach (phone platform, or a synced one like Bitwarden) —
// after that the same credential serves desktop too, via the
// hybrid cross-device path. that is one credential everywhere,
// not a per-device copy.
export const DEVICE_BOUND_NOTE =
  "a passkey created in a desktop platform authenticator " +
  "(e.g. windows hello) lives on that desktop only — this " +
  "phone cannot detect or use it, and nothing here can move " +
  "it. if this phone needs to sign, enroll an approver once " +
  "on the phone (or in a synced authenticator like bitwarden): " +
  "that one credential then works here, and desktop can reach " +
  "it cross-device (qr) where the browser offers it.";

export const LOGIN_REGISTRY = {
  id: "approve-idp-session",
  label: "unified-auth IdP session",
  store: "auth.casuconsulto.click (client approve)",
  signsProposals: false,
};

export const APPROVER_REGISTRY = {
  id: "local-agent-approver",
  label: "local-agent proposal-signing approver",
  store: "approvers.json on the laptop",
  signsProposals: true,
};

// one-sentence separation, reused wherever either domain is
// offered so the wording cannot drift between surfaces.
export const REGISTRY_SEPARATION_NOTE =
  "two separate trust domains live behind this page: the " +
  "unified-auth IdP session (auth.casuconsulto.click, client " +
  "approve — opens deck cards, signs nothing) and the " +
  "local-agent proposal-signing approver (pinned in " +
  "approvers.json on the laptop, the only key that can sign " +
  "proposals). one cannot do the other's job.";

// approver credential descriptors for a proposal ceremony, from
// the agent payload's approver_credential_ids (active approvers
// only; credential ids are not secret).
//
// returns:
//   null  — field absent (agent build predates it): caller must
//           warn and let oz pick the approver credential by
//           hand; silently constraining to nothing would break
//           signing against the old agent, and silently offering
//           everything is the dec 18 trap, so it is loud instead.
//   []    — agent says no active approvers: signing cannot
//           succeed; caller refuses before the ceremony with
//           the enrollment path, instead of burning the nonce
//           on a signature the laptop must refuse.
//   [..]  — descriptors for allowCredentials / excludeCredentials.
export function approverCredentialDescriptors(payload, decode) {
  if (!payload || !Array.isArray(payload.approver_credential_ids)) {
    return null;
  }
  return payload.approver_credential_ids
    .filter((id) => typeof id === "string" && id !== "")
    .map((id) => ({ type: "public-key", id: decode(id),
      transports: [...PASSKEY_TRANSPORTS] }));
}

// banner html for a proposal whose signing credential set is
// unknown or empty; "" when the ceremony is properly
// constrained to enrolled approvers.
export function approverRegistryBannerHtml(payload) {
  const ids = payload && payload.approver_credential_ids;
  if (Array.isArray(ids) && ids.length > 0) return "";
  if (Array.isArray(ids)) {
    return "<strong>no local-agent approver is enrolled on the " +
      "laptop</strong> (approvers.json is empty), so no signature " +
      "can approve this. the IdP login session cannot sign " +
      "proposals. enroll an approver first: elevated cli on the " +
      "laptop, <code>local-agent approve enroll --name " +
      "&lt;name&gt;</code>, enter the one-time code on this " +
      "page's home screen, confirm the fingerprint in the cli — " +
      "then ask tacitus to re-propose.";
  }
  return "<strong>pick the local-agent approver credential, " +
    "not another passkey.</strong> this proposal came from an " +
    "agent build that does not name its enrolled approvers, so " +
    "your authenticator may offer other keys. signing with a " +
    "key that is not in approvers.json will be refused by the " +
    "laptop and burns this proposal.";
}
