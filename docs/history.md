# history / design notes

material moved out of the README during the newcomer readme pass, preserved
for the design rationale and operational detail it carries. it may use
internal shorthand and dated references; the README is the newcomer-facing
description.

---

## unified-auth cutover (dec 31 2026, slice 2 cluster F)

deck-card login is now the unified-auth IdP: a top-level
navigation to the casu-mcp backend
(`GET /deck-cards/v1/auth/login`), which runs code+PKCE
against auth.casuconsulto.click as client approve and
returns the session bearer in the url fragment. the approve
passcode form and the approve-login passkey (casu-mcp
`passkeys.json`) are removed; bus answers name their auth
method `idp-session` and still sign nothing. the
local-agent proposal-signing approver is untouched — same
laptop `approvers.json`, same narrow rp
`approve.casuconsulto.click`, same local enrollment
ceremony, still the only key that signs. entries below
that describe the passcode / login-passkey era are
historical.

# approve

passkey approval page for oz's local-agent — https://approve.casuconsulto.click

phase 2b slice 2 of local-agent phone approval (spec: local-agent `SPEC.md`
section 4). the laptop agent proposes a narrow, mortal write grant; oz
approves, narrows, or denies it here with a passkey; the signed answer
travels back through an untrusted relay mailbox
(`mcp.casuconsulto.click/local-agent/relay/v1/*`, casu-mcp `relay.py`) that
can drop or delay messages but cannot forge one. the agent verifies every
signature against the enrolled key before anything issues.

## two passkey registries (dec 18 2026 conflation incident)

same rp (`approve.casuconsulto.click`), different credentials,
different stores, different authority — the ui labels every
surface with which registry it touches (`assets/registries.js`
owns the wording + the ceremony constraint):

- **approve login passkey** — server-side registry, casu-mcp
  `state/passkeys.json` (deck-cards surface). opens the approve
  session: deck cards, card-bus settings, approval history,
  notification setup. signs nothing. registration is
  passcode/session-gated in this page (deck cards section).
- **local-agent proposal-signing approver** — laptop registry,
  `approvers.json` beside the agent config. the only keys that
  can sign grant/update/exec/ssh proposals and revoke-all.
  enrollment is the local ceremony below (elevated cli code +
  fingerprint confirmation at the machine); never remote,
  never passcode-gated, no signed-enrollment proposal kind —
  the relay cannot add an approver.

incident: oz saved a Bitwarden passkey through the login
registration, granted ssh proposal
`req-20261218-212204-67ec66c9809d` with it, laptop refused
"assertion from an unenrolled key" — correct refusal, conflated
ux. fixes: proposal payloads carry `approver_credential_ids`
(active approvers) and signing ceremonies pass them as
`allowCredentials`, so the login credential is not offered for
signing; empty list refuses before the ceremony with the
enrollment path; absent field (old agent) renders a
pick-the-approver warning. authenticator prompts name the
registry too (rp/user display names differ per ceremony).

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
  exec proposals (phase 3) ride the same link: `kind: "exec"` with an
  exec object (entries of program + argv template with typed
  enum/int/path slots + env names, cwd, max job seconds, max
  concurrent). rendered exact from canonical bytes — no narrowing in
  v1, approve the exact allowlist or deny — under a red code-execution
  banner, with interpreter warnings (python/node/ruby/perl/php/java:
  a script arg is code execution of that script, -c args visible),
  shell interpreters refused, and plain not-a-sandbox text (the
  program can do anything the service account can, network included).
  approve posts `{kind: "approval", exec, assertion}`; deny is the
  same signed denial.
  ssh proposals (phase 3.5, temporary full shell) ride the same
  link: `kind: "ssh"`, canonical `action: "ssh"` with alphabetical
  fields action/cwd/expires_at/id/issued_at/issued_by/node_id/
  public_key/reason/ttl_seconds/user. rendered exact from canonical
  bytes — no narrowing, approve the exact key/user/ttl or deny —
  under a red full-user-shell banner (no command parsing, no argv
  allowlist, no filesystem confinement; scoping is ttl + purpose +
  audit + key expiry), purpose, ttl + key expiry, cwd labeled
  declared-intent-not-enforced, login user, key fingerprint derived
  page-side from the signed public_key (openssh `SHA256:` form,
  cross-checked against any summary fingerprint), and the transport
  restrictions (tailnet `from="100.64.0.0/10"`, no agent/port/X11
  forwarding, sshd `expiry-time`) listed as hygiene, not
  confinement. page-side validation refuses non-ed25519/malformed
  keys and ttl over 14400s before any button renders; kind
  confusion with grant/update/exec refuses both ways. approve posts
  `{kind: "approval", ssh, assertion}` with the ssh object parsed
  from the canonical bytes; deny is the same signed denial. push
  taps open the payload's approve url
  (`?request=<id>`) via `clients.openWindow`, never the pwa root.
- `/?enroll=<id>` or bare page + one-time code — local-agent
  approver enrollment ceremony started in the elevated local cli
  (bare page card carries the numbered guided flow). code checked
  against the ceremony hash page-side, create approver passkey
  (rpId `approve.casuconsulto.click`, user verification required,
  algs -7/-8/-257, attestation none, existing approvers excluded),
  then a test assertion. the key cannot approve until oz confirms
  its fingerprint in the local cli — that local step is the trust
  root, and only then does it enter approvers.json.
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
  `{title, body, url, request_id, expires_at}`; tap always opens the
  (same-origin-only) absolute deep link in a fresh window
  (`clients.openWindow`, never navigate-an-existing-window — ios
  dropped the `?request=` query that way, dec 16 2026). the
  notification carries no authority. if the relay has no push yet,
  the card says "notifications not available yet" and approval is
  unaffected. ios needs add-to-home-screen before push exists; the
  card says so.
- deck cards (phone approvals, dec 16 2026; spec laplaya-remote
  `docs/phone-approvals.md`) — every casu-deck card parked on the
  laptop (approval ask/veto, dialogue) is answerable here too;
  first answer wins, the losing surface names where it came from
  (phone / desktop / veto window / timeout). `/?deck=<phone_id>`
  deep-links one card (push tap lands there); the bare page lists
  pending (soonest expiry first) plus recently resolved. auth is
  the approve service's own passcode against casu-mcp
  (`APPROVE_PASSCODE_HASH` relay-side, dec 18 per-service
  passcodes; legacy shared hash only while unset). login form is
  passcode-first/primary with passkey secondary; the relay's
  registered state is probed on render and an unregistered
  passkey renders disabled with the register-after-passcode-login
  note (dec 18: the old passkey-primary layout + re-render wiping
  the typed passcode read as "passcode stopped working").
  (`mcp.casuconsulto.click/deck-cards/v1`: `POST /auth`,
  `GET /cards[/<phone_id>]`, `POST /cards/<phone_id>/answer|pause`),
  which issues a short-lived bearer kept in **sessionStorage, not
  localStorage**: ios keeps it across app switches within a
  session, a cold start drops it instead of leaving a standing
  credential on the device; 401 returns to the login form with
  the deep link preserved. approval renders yes/no/other with
  yes-and / no-instead toggle + text; dialogue renders every
  field type (text/choice/yes-no-other) with required validation
  mirroring desktop `Dialogue.cs` (`assets/deck.js` pure half,
  node-tested). countdown renders from `expires_at` saying what
  silence does (veto auto-approves, ask timeout denies, dialogue
  timeout reports no answer), paused state shows, other-text
  focus pauses the daemon timer and blur resumes (debounced,
  failures non-fatal), expiry disables answering with honest
  wording, 409 refetches and shows answered-elsewhere/expired.
  list/detail poll every ~5s while visible (`document.hidden`
  skips; hiding never pauses), detail stops at resolved. answers
  echo `card_hash` — bound to the exact card displayed, daemon
  re-verifies. declarative explain/collect only: nothing here is
  passkey-signed and no deck answer can mint a grant.

- card bus (phases 1-2, dec 16 2026; spec laplaya-remote
  `docs/card-bus.md` + amendment) — the deck section reads and
  answers the card bus first (`mcp.casuconsulto.click/cards/v1`,
  same passcode session = phone surface + global-allow admin),
  build-91 relay as fallback when the bus is unreachable. bus
  cards show the scheduled standing answer with veto/escalate
  buttons, present surfaces, and signing-class chips; answers
  carry the hash-bound signed-answer structure (signature null
  in v1 — session auth, named gap, grant cards are not bus
  cards). presence heartbeat while the pwa is foreground
  (30s + visibility), so an absent phone neither auto-answers
  nor blocks. settings on the bare page: phone standing
  answers per class (ask/auto-yes/auto-no/ignore + secs),
  global allow classes, min-objection secs — all behind the
  passcode session.
- approval history + pending explorer (dec 18 2026; ledger
  spec `~/workspace/specs/approval-history.md`) — bare page,
  behind the same approve session (the ledger accepts the
  deck_cards session as the phone surface principal; no
  second credential). read-only lookback over
  `GET mcp.casuconsulto.click/approvals/v1/history`: newest
  first, kind filter server-side, resolution + text search
  client-side over the merged latest-event-per-id view (the
  ledger is one row per event, so current state is the
  highest seq; pending means latest event still pending),
  load-older pagination via `before`. pending entries render
  open and link out to where they can still be answered —
  local-agent proposals to `/?request=<id>` (passkey signing,
  unchanged), deck/bus cards to `/?deck=<id>`; past entries
  collapse to a heading row, click expands the audit detail
  (scope, origin, requested/expires/resolved, answered via,
  id, seq). no answer/edit/delete controls anywhere in
  history. loads lazily on first expand.
  (`assets/history.js` pure half node-tested.)

## interface patterns

expandable settings (oz dec 18 2026 15:13 cst; spec
`~/workspace/specs/interface-patterns.md`): any settings
area with more than 2-3 items goes in an expandable area,
collapsed by default, heading click expands/collapses.
2-3 items or fewer stay open — no click tax for a lone
button. native `<details>/<summary>` via
`assets/ui-patterns.js` `expandableHtml` (keyboard + screen
reader semantics free, chevron shape cue, never color
alone). applied here: card bus settings (6 standing-answer
classes + global allow + min-objection) and the approval
history explorer collapse; passkey registration, enroll,
notify, and revoke (≤3 items each) stay open.

error text distinguishes the three failure families: gone (relay 404 —
expired / relay restarted / already answered, with the next move named),
relay error or unreachable (retry may work), and passkey ceremony
failure (phone-side, relay never saw anything). `assets/errors.js` owns
the wording; tests pin it.

rpId is `approve.casuconsulto.click`, deliberately not the apex: only this
exact host can ever invoke these credentials. origin is checked
byte-for-byte agent-side. moving hosts means re-enrolling every key; that
is the correct trade for a trust root.

## passkey shape (oz dec 20 2026 shared-auth audit)

oz's rule for every casuconsulto.click passkey: residentKey
required (discoverable/synced), transports `[internal, hybrid]`
preserved end to end so desktop offers cross-device qr, rp
`casuconsulto.click`, no per-device enrollment copy. audited
against both registries here; `assets/registries.js` carries the
full reasoning in comments.

- both registries now enroll `residentKey: "required"` (was
  `"preferred"` in login registration and approver enrollment),
  uv required unchanged, no `authenticatorAttachment`
  restriction added or removed in either ceremony.
- every credential descriptor this page builds — login
  allow/exclude, approver allow/exclude, enrollment test
  assertion — carries `transports: ["internal", "hybrid"]`.
  that repairs two breaks in the chain: the casu-mcp legacy
  challenge returns credential ids only (stripping the
  transports `webauthn.py` stored), and login registration
  never sent `getTransports()`, so nothing was stored to
  preserve. `buildPasskeyRegistration` now sends the
  authenticator's actual transports; casu-mcp's legacy
  translator already forwards them into `passkeys.json`.
- approver rp stays `approve.casuconsulto.click`, not the apex,
  on purpose: local-agent `webauthn.go` pins the narrow rp and
  its tests refuse an apex rpIdHash — with the apex any sibling
  subdomain could drive a signing ceremony and phish a
  signature over attacker-chosen challenge bytes. residentKey
  required does not weaken signing: discoverable is not
  synced, backup eligibility is the authenticator's choice, a
  synced-authenticator (Bitwarden) approver was already an
  allowed enrollment, and neither verifier checks the BE/BS
  backup flags. forcing platform attachment would be a new
  tighter policy breaking that path — oz's explicit call if
  wanted, never a silent shape fix.
- login rp is server-owned, so the apex/shared-store half of
  the rule cannot land from this page: casu-mcp
  `deck_cards.py` `PASSKEY_RP_ID` (plus the relay
  push-subscribe surface) sends `rp_id` in the challenge body,
  and `webauthn.py` partitions `passkeys.json` by rp and
  verifies rpIdHash against it. a client-only flip would fail
  verification and orphan the enrolled login credential. this
  page already honors the server-sent `rp_id`, so the move
  lands server-side (casu-mcp rp + registry partition + one
  re-enrollment, passcode fallback throughout) with no page
  change owed.
- device-bound copy (`DEVICE_BOUND_NOTE` in registries.js,
  reused in enrollment, login, settings, and ceremony-error
  wording): a desktop platform passkey (windows hello) is
  invisible to the phone and nothing here moves it; one phone
  (or synced-authenticator) enrollment is what makes signing /
  login work on the phone, and desktop then reaches that same
  credential cross-device (qr). one credential everywhere,
  not a per-device copy.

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
`icons/`. prod is the cloudzy box origin (dec 17 2026, vercel out):
caddy vhost approve.casuconsulto.click, root `/srv/approve-prod/www`,
sw.js no-store. deploy goes through the driver service channel
from the `approve` manifest in deploy-budget `registry.json`
(dec 20 2026; before that it was a hand rsync precedent — the
manifest encodes exactly that sync set, never
tests/tools/.vercel, token verified at
approve.casuconsulto.click/.deploy-token, verify checks pin the
live passkey options shape). back up `/srv/approve-prod/www` on
the box before a deploy that changes ceremony shape. the box
checkout under `/srv/approve-prod` may be dirty versus its HEAD
from rsync deploys — do not pull there without checking status
first.

no external fonts (system stacks; google fonts breaks surfaces).
mobile-first; the phone is the approval device.
