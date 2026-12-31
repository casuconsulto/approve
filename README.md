# approve

the passkey approval page for **local-agent**, a program that runs on
oz's laptop and does work there on request. when local-agent wants to
do something sensitive — write files, run a program, update itself,
open a temporary ssh shell — it first creates a proposal, and oz
approves, narrows, or denies that proposal on this page with a passkey
(a cryptographic credential stored on his phone or in a password
manager). live at https://approve.casuconsulto.click

this repo is only the static web page. the laptop program, the relay
that carries proposals and answers, and the identity provider that
handles login all live in other repos (see "related" below).

## what it does

- **proposal approval** (`/?request=<id>`): renders a proposal from its
  exact signed bytes — what oz sees is what he signs — and cross-checks
  the hash before showing any button; a mismatch refuses. proposal
  kinds: a narrow, expiring file-write grant (which can be narrowed —
  fewer verbs, tools, paths, shorter lifetime — but never widened), a
  signed self-update, an exec program allowlist, and a temporary ssh
  shell grant. destructive scope is styled loudly. proposals live
  5 minutes; letting one time out is a denial.
- **approver enrollment** (`/?enroll=<id>`, or a one-time code typed on
  the bare page): creates a new signing passkey. enrollment starts in
  local-agent's local command-line tool and only takes effect after oz
  confirms the key's fingerprint at the laptop — that local step is the
  trust root, and enrollment is never remote-only.
- **proposal queue + cap override** (bare page queue card,
  `?queue=<node_id>`, and on proposal pages whose payload carries
  queue fields): proposals queue fifo with up to `max_signable`
  (default 64, bounds 1..256) signable at once, each its own
  request/nonce and signing page (`signables[]`; `signable` is the
  compat first entry, and an old agent sending only it reads as a
  one-entry list); the expandable queue view shows live ssh grants
  (purpose, fingerprint, expiry), every signable proposal linked
  to its page with its consequence line + asked-again badge, and
  queued/blocked proposals with position + blocked reason, naming
  the blocker (`blocked_by`: a signable proposal ahead, or the
  live grant /
  cooldown holding the cap — "blocked by ssh <purpose> (<id>)
  until <expiry>"). payloads without
  queue fields (old agent) render unchanged. the bare page
  auto-loads a saved/`?node=`/`?queue=` node's queue; a
  blocked-on-cap head ssh proposal (status or `blocked_reason`
  token at position 1) opens the section and is preselected for
  the override, with the understanding checkbox still oz's to
  tick. oz — and only oz,
  only here — can deliberately override the one-live-ssh-grant
  cap: pick one specific queued ssh proposal, read the
  concurrent-full-shells warning, choose `max_live_ssh` 2..256 and
  a duration <=4h, and passkey-sign the canonical `cap_override`
  object `{action, admit_request_id, expires_at, id, issued_at,
  max_live_ssh, node_id}` (alphabetical keys, fixture-pinned),
  posted to the relay cap-override mailbox like revoke-all.
  admission is not approval: the admitted proposal still needs
  its own passkey signature; the cap returns to 1 on expiry and
  never kills a live grant. wire shapes live in
  `assets/queue.js` header comments.
- **revoke all**: the bare page can sign a revoke-all for a laptop node,
  cancelling every outstanding grant. it only ever narrows access.
- **deck cards**: approval/dialogue cards parked by **casu-deck** (oz's
  desktop companion app) can also be answered here, behind the
  unified-auth IdP login (auth.casuconsulto.click, client approve),
  with a read-only approval history and pending list. login is a
  top-level navigation through the relay backend, which runs the
  code+PKCE flow and returns the session bearer in the url fragment.
  these answers are session-authenticated, not passkey-signed, and can
  never mint a grant.
- **push notifications**: an installable PWA; a push tap opens the
  specific proposal or card. the notification itself carries no
  authority — approving still takes the passkey ceremony.

## two trust domains (important)

the page touches two separate trust domains that are easy to
confuse, so the ui labels which one each surface uses:

- **unified-auth IdP session** — auth.casuconsulto.click, client
  approve; only opens this page's session (deck cards, history,
  settings). it signs nothing.
- **local-agent approver passkey** — stored on the laptop; the only keys
  that can sign proposals and revoke-all. signing ceremonies only offer
  enrolled approver credentials, so another passkey can't be picked by
  mistake.

the signing credential is bound to the exact host
`approve.casuconsulto.click` (its WebAuthn relying-party id), so no
sibling subdomain can invoke it. moving hosts would mean re-enrolling
every key; that is the intended trade for a trust root.

## how it works

local-agent sends a proposal to a relay mailbox (part of **casu-mcp**,
the shared API server for oz's projects) and oz opens the link here.
the page fetches the proposal, verifies its canonical form
(`assets/canonical.js` — sorted keys, every field explicit, byte-for-byte
the same encoding the laptop uses), and on approve, signs with the
approver passkey and posts the signed answer back through the relay.
the relay is untrusted: it can drop or delay messages but cannot forge
one, because local-agent verifies every signature against the enrolled
keys before issuing anything. if page and laptop ever disagree on the
encoding, approvals fail closed and loud.

the service worker (`sw.js`) is a push doorbell only — no fetch handler,
no caches — so the page oz signs from is always the deployed bytes,
never a stale copy.

## structure

```
index.html            the page (all views)
assets/app.js         main ui logic
assets/canonical.js   proposal encoding, byte-matched to local-agent
assets/registries.js  the trust-domain separation wording and rules
assets/deck.js        deck-card rendering/validation (pure half)
assets/history.js     approval-history shaping (pure half)
assets/errors.js      error wording (gone / relay / ceremony failures)
assets/ssh-card.js    ssh-proposal rendering
assets/consequence.js consequence line + asked-again badge (pure half)
assets/queue.js       proposal queue view + cap override (pure half)
sw.js                 push service worker (no caching)
manifest.webmanifest  PWA manifest
tests/                node tests for the pure modules
testdata/             canonical-encoding fixtures copied from local-agent
tools/make-icons.py   icon generation
```

## run / test

no build step and no dependencies. to look at the ui locally:

```
python3 -m http.server 8000
# then open http://localhost:8000
```

note that real approval, enrollment, deck, and push flows talk to the
deployed relay and require passkeys bound to the production host, so
locally you mostly see the shell and error states.

tests (node, no install needed):

```
npm test
```

## status / notes

personal infrastructure, built for one person's laptop and phone; it is
not a general-purpose approval product. the page is mobile-first
because the phone is the approval device, and it uses system font
stacks only (no external fonts).

deployment is a static sync through the org's deployment driver (the
tool that deploys projects from a registry manifest and verifies a
per-deploy token live on the site); the sync set is `index.html` +
`assets/` + `manifest.webmanifest` + `sw.js` + `icons/`.

## related

- local-agent — the laptop program that proposes and verifies
  (https://github.com/casuconsulto/local-agent)
- casu-mcp — the shared API server hosting the relay mailbox and deck
  endpoints (https://github.com/casuconsulto/casu-mcp)
- [docs/history.md](docs/history.md) — design notes and history moved
  out of this readme

## glossary

| term | meaning |
|---|---|
| canonical | the public production hostname/address |
