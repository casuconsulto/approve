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
- `/?enroll=<id>` or bare page + one-time code — passkey registration
  ceremony started in the elevated local cli. code checked against the
  ceremony hash page-side, register (rpId `approve.casuconsulto.click`,
  user verification required, algs -7/-8/-257, attestation none), then a
  test assertion. the key cannot approve until oz confirms its fingerprint
  in the local cli — that local step is the trust root.
- bare page — revoke all grants for a node: page-generated nonce, signed
  revoke-all, posted to the relay. only ever narrows access.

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

## deploy

static: `index.html` + `assets/`. vercel project `approve`, prod domain
approve.casuconsulto.click. deploy from a clean copy (index.html + assets/
+ .vercel/ only, never .harness):

```
~/workspace/vercel-cli/node_modules/.bin/vercel deploy --prod --yes --scope ozmos
```

no external fonts (system stacks; google fonts breaks surfaces).
mobile-first; the phone is the approval device.
