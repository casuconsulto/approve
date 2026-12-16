# approve

passkey approval page for oz's local-agent — https://approve.casuconsulto.click

phase 2b slice 2 of local-agent phone approval (spec: local-agent `SPEC.md`
section 4). the laptop agent proposes a narrow, mortal write grant; oz
approves, narrows, or denies it here with a passkey; the signed answer
travels back through an untrusted relay mailbox
(`mcp.casuconsulto.click/local-agent/relay/v1/*`, casu-mcp `relay.py`) that
can drop or delay messages but cannot forge one. the agent verifies every
signature against the enrolled key before anything issues.

## flows

- `/?request=<id>` — render the proposal from its canonical bytes (what oz
  sees is what he signs; hash/challenge/re-canonicalization cross-checked
  before any button renders, mismatch refuses loud). destructive scope
  (delete verb, hard delete, broad paths) is visually loud. narrow verbs /
  tools / paths (+subfolder) / ttl / hard-delete-off / backups-on;
  narrowing re-canonicalizes and signs the narrowed bytes. widening is not
  offered. deny takes optional signed text; denial starts the agent-side
  cooldown. proposals live 5 minutes; timeout is a denial.
  signed self-update proposals (phase 2b.2) ride the same link: kind is
  read from the canonical bytes (`action: "update"`), never the summary
  hint, and a hint contradicting the bytes refuses. rendered exact (no
  narrowing) with destructive styling — approving is code execution —
  version/current, url, changelog, zip/exe sha256 (truncated, full under
  a disclosure), and a red rollback/downgrade banner when `rollback` is
  set or the version is not newer than the running one. approve signs
  the update bytes and posts `{kind: "approval", update, assertion}`;
  deny signs the same denial kind as grants.
- `/?enroll=<id>` or bare page + one-time code — passkey registration
  ceremony started in the elevated local cli. code checked against the
  ceremony hash page-side, register (rpId `approve.casuconsulto.click`,
  user verification required, algs -7/-8/-257, attestation none), then a
  test assertion. the key cannot approve until oz confirms its fingerprint
  in the local cli — that local step is the trust root.
- bare page — revoke all grants for a node: page-generated nonce, signed
  revoke-all, posted to the relay. only ever narrows access.
- bare page / `/?notify=1` — enable notifications (phase 2b.1 slice C).
  installable pwa (`manifest.webmanifest`, standalone, icons from
  `tools/make-icons.py`); `sw.js` is a push doorbell only — no fetch
  handler, no caches, so the page oz signs from is always the deployed
  bytes, never a stale copy. subscribing takes a one-time code from
  `local-agent approve notify-code` (normalized like enrollment codes);
  the page fetches the relay's vapid public key
  (`GET /page/push/vapid-public-key`), subscribes, and posts
  `{code, subscription}` to `/page/push/subscribe`. push payload is
  `{title, body, url, request_id, expires_at}`; tap focuses an existing
  approve window or opens the (same-origin-only) url. the notification
  carries no authority. if the relay has no push yet, the card says
  "notifications not available yet" and approval is unaffected. ios
  needs add-to-home-screen before push exists; the card says so.

error text distinguishes the three failure families: gone (relay 404 —
expired / relay restarted / already answered, with the next move named),
relay error or unreachable (retry may work), and passkey ceremony
failure (phone-side, relay never saw anything). `assets/errors.js` owns
the wording; tests pin it.

rpId is `approve.casuconsulto.click`, deliberately not the apex: only this
exact host can ever invoke these credentials. origin is checked
byte-for-byte agent-side. moving hosts means re-enrolling every key; that
is the correct trade for a trust root.

## canonical bytes

`assets/canonical.js` mirrors local-agent `grant.go`/`approve.go` exactly
(sorted keys, every field explicit, path normalization in the form the
agent declares in the relay payload — `path_normalization: windows|posix`,
windows lowercases, posix keeps case — challenge
= sha256(canonical || nonce || node_id)). `testdata/canonical-fixtures.json`
is copied from the agent repo; `npm test` proves byte parity against every
vector. if page and agent ever disagree, approvals fail closed and loud.
update bytes (`canonicalUpdateBytes`) are the 2b.2 shared contract:
compact json, sorted keys, fields action/changelog/current_version/
exe_sha256/expires_at/id/issued_at/issued_by/node_id/rollback/url/
version/zip_sha256, pinned by an exact-string fixture test.

## deploy

static: `index.html` + `assets/` + `manifest.webmanifest` + `sw.js` +
`icons/`. vercel project `approve`, prod domain
approve.casuconsulto.click. deploy from a clean copy (those files +
.vercel/ linkage only, never .harness/tests/tools):

```
~/workspace/vercel-cli/node_modules/.bin/vercel deploy --prod --yes --scope ozmos
```

no external fonts (system stacks; google fonts breaks surfaces).
mobile-first; the phone is the approval device.
