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
