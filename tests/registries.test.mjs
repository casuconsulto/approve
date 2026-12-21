// registry separation pins (dec 18 2026 conflation incident):
// the approve login passkey (casu-mcp passkeys.json) and the
// local-agent proposal-signing approver (laptop approvers.json)
// share an rp, so separation has to be enforced by
// allowCredentials and named in every surface that offers
// either one.
import test from "node:test";
import assert from "node:assert/strict";
import {
  LOGIN_REGISTRY, APPROVER_REGISTRY, REGISTRY_SEPARATION_NOTE,
  PASSKEY_TRANSPORTS, DEVICE_BOUND_NOTE,
  approverCredentialDescriptors, approverRegistryBannerHtml,
} from "../assets/registries.js";
import { deckLoginHtml, passkeyRegisterOptions } from "../assets/deck.js";

const decode = (id) => new TextEncoder().encode(id);

test("registries: distinct labels, stores, authority", () => {
  assert.equal(LOGIN_REGISTRY.label, "approve login passkey");
  assert.equal(APPROVER_REGISTRY.label,
    "local-agent proposal-signing approver");
  assert.notEqual(LOGIN_REGISTRY.store, APPROVER_REGISTRY.store);
  assert.match(LOGIN_REGISTRY.store, /passkeys\.json/);
  assert.match(APPROVER_REGISTRY.store, /approvers\.json/);
  assert.equal(LOGIN_REGISTRY.signsProposals, false);
  assert.equal(APPROVER_REGISTRY.signsProposals, true);
  assert.match(REGISTRY_SEPARATION_NOTE, /approve login passkey/);
  assert.match(REGISTRY_SEPARATION_NOTE,
    /local-agent proposal-signing approver/);
  assert.match(REGISTRY_SEPARATION_NOTE, /signs nothing/);
});

test("approver descriptors: absent field is null (old agent), " +
     "empty is empty (none enrolled), ids become descriptors", () => {
  assert.equal(approverCredentialDescriptors({}, decode), null);
  assert.equal(approverCredentialDescriptors(null, decode), null);
  assert.equal(
    approverCredentialDescriptors(
      { approver_credential_ids: "nope" }, decode), null);
  assert.deepEqual(
    approverCredentialDescriptors(
      { approver_credential_ids: [] }, decode), []);
  const out = approverCredentialDescriptors(
    { approver_credential_ids: ["abc", "", 42, "def"] }, decode);
  assert.equal(out.length, 2);
  assert.equal(out[0].type, "public-key");
  assert.deepEqual([...out[0].id], [...decode("abc")]);
  assert.deepEqual([...out[1].id], [...decode("def")]);
  // signing descriptors carry [internal, hybrid] too, so a
  // desktop proposal ceremony can reach the phone credential
  // cross-device instead of only offering this-device keys
  assert.deepEqual(PASSKEY_TRANSPORTS, ["internal", "hybrid"]);
  assert.deepEqual(out[0].transports, ["internal", "hybrid"]);
  assert.deepEqual(out[1].transports, ["internal", "hybrid"]);
});

test("banner: silent when constrained, enroll path when empty, " +
     "pick-the-approver warning when unknown", () => {
  assert.equal(approverRegistryBannerHtml(
    { approver_credential_ids: ["abc"] }), "");
  const empty = approverRegistryBannerHtml(
    { approver_credential_ids: [] });
  assert.match(empty, /no local-agent approver is enrolled/);
  assert.match(empty, /approvers\.json/);
  assert.match(empty, /local-agent approve enroll/);
  assert.match(empty, /approve login passkey cannot sign/);
  const unknown = approverRegistryBannerHtml({});
  assert.match(unknown, /pick the local-agent approver credential/);
  assert.match(unknown, /not the approve login passkey/);
  assert.match(unknown, /burns this proposal/);
});

test("login surface names the login registry and its limit", () => {
  const unregistered = deckLoginHtml({ passkeyState: "unregistered" });
  assert.match(unregistered,
    /register an approve login passkey/);
  assert.match(unregistered, /signs nothing/);
  assert.match(unregistered,
    /local-agent proposal-signing approver/);
  const registered = deckLoginHtml({ passkeyState: "registered" });
  assert.match(registered, /log in with approve login passkey/);
});

test("login registration names itself in the authenticator", () => {
  const opts = passkeyRegisterOptions({
    challenge: "AA", rp_id: "approve.casuconsulto.click",
    allow_credentials: [],
  });
  assert.match(opts.rp.name, /approve login/);
  assert.match(opts.user.displayName, /approve login/);
  assert.doesNotMatch(opts.rp.name, /local-agent/);
});

test("device-bound note: desktop platform key invisible on phone, " +
     "one phone enrollment is the fix", () => {
  assert.match(DEVICE_BOUND_NOTE, /desktop platform authenticator/);
  assert.match(DEVICE_BOUND_NOTE, /cannot detect or use it/);
  assert.match(DEVICE_BOUND_NOTE, /enroll once on the phone/);
  assert.match(DEVICE_BOUND_NOTE, /cross-device \(qr\)/);
});

test("app.js approver enrollment shape: residentKey required, " +
     "narrow rp, transports on the test assertion", async () => {
  const { readFile } = await import("node:fs/promises");
  const app = await readFile(
    new URL("../assets/app.js", import.meta.url), "utf8");
  assert.match(app, /residentKey: "required"/);
  assert.doesNotMatch(app, /residentKey: "preferred"/);
  // signing rp stays the narrow approve host (local-agent pins
  // it; apex would let any sibling subdomain drive signing)
  assert.match(app, /rp: \{ id: RP_ID,/);
  assert.doesNotMatch(app, /rp: \{ id: "casuconsulto\.click"/);
  assert.match(app, /transports: \[\.\.\.PASSKEY_TRANSPORTS\]/);
  // no silent authenticatorAttachment tightening either way
  assert.doesNotMatch(app, /authenticatorAttachment:/);
});
