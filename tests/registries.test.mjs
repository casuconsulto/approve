// trust-domain separation pins (dec 18 2026 conflation
// incident; unified-auth slice 2 retired the login passkey):
// the IdP session (auth.casuconsulto.click, client approve)
// opens deck cards and signs nothing; the local-agent
// proposal-signing approver (laptop approvers.json) is the
// only signing key, enforced by allowCredentials and named
// in every surface that offers either one.
import test from "node:test";
import assert from "node:assert/strict";
import {
  LOGIN_REGISTRY, APPROVER_REGISTRY, REGISTRY_SEPARATION_NOTE,
  PASSKEY_TRANSPORTS, DEVICE_BOUND_NOTE,
  approverCredentialDescriptors, approverRegistryBannerHtml,
} from "../assets/registries.js";
import { deckLoginHtml } from "../assets/deck.js";

const decode = (id) => new TextEncoder().encode(id);

test("registries: distinct labels, stores, authority", () => {
  assert.equal(LOGIN_REGISTRY.label, "unified-auth IdP session");
  assert.equal(APPROVER_REGISTRY.label,
    "local-agent proposal-signing approver");
  assert.notEqual(LOGIN_REGISTRY.store, APPROVER_REGISTRY.store);
  assert.match(LOGIN_REGISTRY.store, /auth\.casuconsulto\.click/);
  assert.match(LOGIN_REGISTRY.store, /client approve/);
  assert.match(APPROVER_REGISTRY.store, /approvers\.json/);
  assert.equal(LOGIN_REGISTRY.signsProposals, false);
  assert.equal(APPROVER_REGISTRY.signsProposals, true);
  assert.match(REGISTRY_SEPARATION_NOTE, /unified-auth IdP session/);
  assert.match(REGISTRY_SEPARATION_NOTE, /auth\.casuconsulto\.click/);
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
  assert.match(empty, /IdP login session cannot sign/);
  const unknown = approverRegistryBannerHtml({});
  assert.match(unknown, /pick the local-agent approver credential/);
  assert.match(unknown, /not another passkey/);
  assert.match(unknown, /burns this proposal/);
});

test("login surface names the IdP and its limit", () => {
  const html = deckLoginHtml({});
  assert.match(html, /log in via auth\.casuconsulto\.click/);
  assert.match(html, /sign nothing/);
  assert.match(html, /separate\s+approver key/);
  assert.doesNotMatch(html, /passcode/);
  assert.doesNotMatch(html, /deck-passkey/);
});

test("device-bound note: desktop platform key invisible on phone, " +
     "one phone enrollment is the fix", () => {
  assert.match(DEVICE_BOUND_NOTE, /desktop platform authenticator/);
  assert.match(DEVICE_BOUND_NOTE, /cannot detect or use it/);
  assert.match(DEVICE_BOUND_NOTE, /enroll an approver once\s+on the phone/);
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
