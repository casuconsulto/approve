// consequence line + asked-again badge (approval-card-identity
// spec, dec 26 2026): every card states in plain words what yes
// does, what no does, what expiry does, and the scope consented
// to — above the raw canonical/detail fields, never instead of
// them. pure normalization + html builder, no dom, no fetch —
// app.js / ssh-card.js / queue.js place the block, node tests pin
// the wording.
//
// wire contract (relay slice serves this; the page is tolerant of
// absence and malformation — an old payload with none of these
// fields renders the client-side template for its kind, and a
// malformed field falls back per-field, never blocks signing).
// identity is nested, not top-level (relay slice, dec 26 2026):
//
//   { identity: {
//       dedupe_key: "…",                        // question id
//       ask_count: 3,                           // times asked
//       last_asked_at: "2026-12-26T20:50:00Z", // rfc3339
//       coalesced_into: "req-…" | null,         // primary request
//                                               // this ask folded
//                                               // into, if any
//       consequence: { yes, no, expiry, scope,  // plain words,
//                      line } } }               // template-made
//                                               // relay-side; line
//                                               // is the composed
//                                               // one-liner
//
// queue entries (signable + queued) may carry the same identity
// object. older shapes still read, per-field, in precedence
// order: payload.identity.* wins, then top-level fields, then
// proposal.identity.*, then proposal.* — a valid identity value
// is authoritative (ask_count 1 there means first ask, even if a
// stale top-level count says otherwise), a malformed one falls
// through to the next source. scope is either a bare token
// (once / session / standing) the page expands into plain
// words — standing names its revocation path — or a full plain-
// words sentence rendered as given. ask_count aliases:
// askCount; last-asked aliases: last_asked, asked_at.

const esc = (s) => String(s).replace(/[&<>"']/g,
  (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

const isObj = (v) => !!v && typeof v === "object" && !Array.isArray(v);

// one relay consequence field: a non-empty string, trimmed and
// capped so a bloated payload cannot blow up the card layout.
// anything else is absent, and the template fills the gap.
const FIELD_CAP = 512;
function fieldText(v) {
  if (typeof v !== "string") return "";
  const text = v.trim();
  return text ? text.slice(0, FIELD_CAP) : "";
}

// kind tokens as the relay/canonical bytes name them, folded to
// the template keys below. unknown kinds get the generic template
// — a consequence line with honest general words beats none.
const KIND_ALIASES = {
  grant: "grant",
  exec: "exec",
  ssh: "ssh",
  update: "update",
  enroll: "enroll",
  enrollment: "enroll",
  "cap-override": "cap-override",
  cap_override: "cap-override",
};
export function consequenceKind(kind) {
  return KIND_ALIASES[String(kind || "").toLowerCase()] || "generic";
}

// bare scope tokens expanded to plain words. standing names the
// revocation path (spec: scope shown = scope consented, and a
// standing grant says how it ends). a scope that is already a
// sentence passes through untouched.
const SCOPE_WORDS = {
  once: "once — this one proposal only; it does not renew itself",
  one_time: "once — this one proposal only; it does not renew itself",
  "one-time": "once — this one proposal only; it does not renew itself",
  session: "session — until the session ends or it is revoked",
  standing: "standing — stays in effect until revoked "
    + "(revoke-all on this page's home screen, or removed on "
    + "the laptop)",
};
function scopeText(raw, templateScope) {
  const text = fieldText(raw);
  if (!text) return templateScope;
  return SCOPE_WORDS[text.toLowerCase()] || text;
}

// client-side consequence templates per kind: the fallback when
// the relay payload carries no consequence object (old payloads),
// and the per-field filler when it carries a partial one. ctx:
// {nodeId} when the caller knows it. wording mirrors what the
// cards already promise elsewhere (denial cooldown, admission is
// not approval, fingerprint gate) so the line never contradicts
// the detail below it.
const TEMPLATES = {
  grant: (ctx) => ({
    yes: `tacitus gets exactly the file access listed below${
      ctx.nodeId ? ` on ${ctx.nodeId}` : ""} — those paths, verbs, `
      + "and tools, until the grant expiry below. nothing beyond it.",
    no: "nothing is granted. a signed denial also starts a "
      + "15-minute cooldown before tacitus can propose again.",
    expiry: "doing nothing also denies: the proposal expires on "
      + "its own and nothing is granted.",
    scope: "once — this grant only, until its expiry; it does "
      + "not renew itself",
  }),
  exec: (ctx) => ({
    yes: "tacitus can run exactly the program(s) and argv "
      + `template listed below${ctx.nodeId ? ` on ${ctx.nodeId}` : ""}, `
      + "within the job caps, until the grant expiry below.",
    no: "nothing runs. no program is allowlisted under this "
      + "proposal.",
    expiry: "doing nothing also denies: the proposal expires on "
      + "its own and nothing runs.",
    scope: "once — this allowlist only, until its expiry; a "
      + "different program or argument needs a fresh proposal",
  }),
  ssh: (ctx) => ({
    yes: "one temporary key is authorized for a full user shell"
      + `${ctx.nodeId ? ` on ${ctx.nodeId}` : ""} for the ttl below. `
      + "anyone holding that key during the window has the shell.",
    no: "no key is authorized and no shell opens.",
    expiry: "doing nothing also denies: the proposal expires on "
      + "its own and no key is authorized. an approved key also "
      + "dies at its expiry below, even if the agent is down.",
    scope: "once — one temporary key for the ttl window only; "
      + "never a standing key",
  }),
  update: (ctx) => ({
    yes: "the new local-agent binary below is downloaded, "
      + `hash-checked, installed, and run${
        ctx.nodeId ? ` on ${ctx.nodeId}` : ""}. this is code execution.`,
    no: "nothing is updated; the running version stays.",
    expiry: "doing nothing also denies: the proposal expires on "
      + "its own and the running version stays.",
    scope: "once — exactly this version, url, and hashes; a "
      + "different build needs a fresh proposal",
  }),
  enroll: () => ({
    yes: "a new approver passkey is created on this device. it "
      + "cannot sign anything until the fingerprint is confirmed "
      + "in the cli on the laptop — that confirmation is the gate.",
    no: "not completing this creates nothing; no key is "
      + "registered.",
    expiry: "the ceremony expires on its own and the one-time "
      + "code dies with it; start a fresh one in the cli.",
    scope: "standing — once confirmed in the cli, this key can "
      + "sign future proposals until revoked (revoke-all on this "
      + "page's home screen, or removed from approvers.json on "
      + "the laptop)",
  }),
  "cap-override": (ctx) => ({
    yes: "the one queued ssh proposal you pick below becomes "
      + `signable despite the cap${ctx.nodeId ? ` on ${ctx.nodeId}` : ""}, `
      + "and the cap rises for the window you choose. admission "
      + "is not approval: no shell opens from this signature "
      + "alone — that proposal still needs its own passkey "
      + "signature over its exact scope.",
    no: "the cap stays as it is and the proposal stays queued.",
    expiry: "not signing leaves the cap unchanged. a signed "
      + "override expires on its own: the cap returns to 1 and "
      + "no live grant is killed.",
    scope: "once — one named queued proposal, cap raised only "
      + "for the chosen window",
  }),
  generic: () => ({
    yes: "exactly what is listed below is approved, nothing "
      + "beyond it.",
    no: "nothing is approved.",
    expiry: "doing nothing also denies: the proposal expires on "
      + "its own.",
    scope: "once — this one proposal only; it does not renew "
      + "itself",
  }),
};

// the objects identity fields may ride on, highest precedence
// first: payload.identity (the relay shape), the payload itself
// (older top-level fields), proposal.identity, the proposal
// summary object (older nested fields). queue entries are
// payloads here too — an entry's own identity reads the same way.
function identitySources(payload) {
  if (!isObj(payload)) return [];
  const proposal = isObj(payload.proposal) ? payload.proposal : {};
  return [payload.identity, payload, proposal.identity, proposal]
    .filter(isObj);
}

// first non-empty text for `key` across the identity sources.
function identityText(payload, key) {
  for (const source of identitySources(payload)) {
    const text = fieldText(source[key]);
    if (text) return text;
  }
  return "";
}

// normalize the consequence out of a relay payload. never throws,
// whatever the payload shape: missing/malformed fields fall back
// to the kind's template field by field, identity.consequence
// first (see identitySources). line is the relay's composed
// one-liner, "" when absent. source says whether the relay
// supplied any of it ("relay") or the page templated all of it
// ("template") — tests and debugging read it, oz doesn't.
export function normalizeConsequence(payload, kind, ctx = {}) {
  const template = TEMPLATES[consequenceKind(kind)](
    isObj(ctx) ? ctx : {});
  const raws = identitySources(payload)
    .map((source) => source.consequence).filter(isObj);
  const pick = (key) => {
    for (const raw of raws) {
      const text = fieldText(raw[key]);
      if (text) return text;
    }
    return "";
  };
  const yes = pick("yes");
  const no = pick("no");
  const expiry = pick("expiry");
  const scope = pick("scope");
  const line = pick("line");
  return {
    yes: yes || template.yes,
    no: no || template.no,
    expiry: expiry || template.expiry,
    scope: scopeText(scope, template.scope),
    line,
    source: yes || no || expiry || scope || line
      ? "relay" : "template",
  };
}

// normalize ask-count identity out of a relay payload. returns
// null when the question was asked once (or the count is absent
// or malformed everywhere) — no badge for a first ask. the first
// parseable count in precedence order decides, so a valid
// identity.ask_count of 1 suppresses a stale top-level count,
// while a malformed identity count falls through. lastAskedAt
// is an rfc3339 string or "" when absent/unparseable; the badge
// shows without the time rather than not at all. dedupeKey and
// coalescedInto ride along for the question-id line, "" when
// absent.
export function normalizeAskCount(payload) {
  const sources = identitySources(payload);
  if (!sources.length) return null;
  let count = NaN;
  for (const source of sources) {
    for (const rawCount of [source.ask_count, source.askCount]) {
      const parsed = typeof rawCount === "string"
        && /^\d+$/.test(rawCount.trim())
        ? Number(rawCount.trim())
        : typeof rawCount === "number" && Number.isFinite(rawCount)
          ? Math.trunc(rawCount)
          : NaN;
      if (Number.isInteger(parsed)) { count = parsed; break; }
    }
    if (Number.isInteger(count)) break;
  }
  if (!Number.isInteger(count) || count < 2) return null;
  const rawTime = sources
    .flatMap((source) => [source.last_asked_at, source.last_asked,
      source.asked_at])
    .find((v) => typeof v === "string" && v.trim()
      && !Number.isNaN(Date.parse(v.trim())));
  return {
    count,
    lastAskedAt: rawTime ? rawTime.trim() : "",
    dedupeKey: identityText(payload, "dedupe_key"),
    coalescedInto: identityText(payload, "coalesced_into"),
  };
}

// the dedupe key alone, for cards that show the question id even
// on a first ask. "" when absent or malformed.
export function dedupeKeyOf(payload) {
  return identityText(payload, "dedupe_key");
}

// the primary request this ask coalesced into, "" when this is
// the primary (or the field is absent/malformed).
export function coalescedIntoOf(payload) {
  return identityText(payload, "coalesced_into");
}

// "asked again ×3 · last asked <time>" — text and a dashed
// border carry it, never color alone (protanomaly). opts:
// {fmtTime} formats the rfc3339 last-asked time; a formatter
// that throws or returns junk drops the time, not the badge.
export function askCountBadgeHtml(ask, opts = {}) {
  if (!isObj(ask) || !Number.isInteger(ask.count) || ask.count < 2) {
    return "";
  }
  let when = "";
  if (ask.lastAskedAt) {
    try {
      const formatted = (opts.fmtTime || ((rfc) => rfc))(ask.lastAskedAt);
      if (typeof formatted === "string" && formatted) {
        when = ` · last asked ${esc(formatted)}`;
      }
    } catch { /* badge without the time */ }
  }
  return `<span class="ask-badge">asked again ×${ask.count}${when}</span>`;
}

// the consequence block: badge + question id in the head row,
// the relay's composed line when it sent one, then
// yes/no/expiry/scope as labeled lines. callers place it above
// the raw canonical/detail fields. consequence/ask are the
// normalized shapes above; anything malformed renders the
// generic template instead of throwing — this block must never
// be the reason a signing card fails to render.
export function consequenceBlockHtml(consequence, ask, opts = {}) {
  const c = isObj(consequence) ? consequence : {};
  const fallback = TEMPLATES.generic({});
  const line = (label, value, templateValue) =>
    `<li><strong>${label}:</strong> ${
      esc(fieldText(value) || templateValue)}</li>`;
  const dedupeKey = fieldText(opts.dedupeKey)
    || (isObj(ask) ? fieldText(ask.dedupeKey) : "");
  const coalescedInto = fieldText(opts.coalescedInto)
    || (isObj(ask) ? fieldText(ask.coalescedInto) : "");
  const badge = askCountBadgeHtml(ask, opts);
  const composed = fieldText(c.line);
  return `
    <div class="consequence">
      <p class="consequence-head"><strong>what your answer does</strong>${
        badge ? ` ${badge}` : ""}${
        dedupeKey ? ` <span class="mut">question <span class="mono">${
          esc(dedupeKey.slice(0, 16))}${dedupeKey.length > 16 ? "…" : ""
          }</span></span>` : ""}${
        coalescedInto ? ` <span class="mut">coalesced into <span class="mono">${
          esc(coalescedInto.slice(0, 32))}${coalescedInto.length > 32 ? "…" : ""
          }</span></span>` : ""}</p>${
        composed ? `
      <p class="consequence-line">${esc(composed)}</p>` : ""}
      <ul class="consequence-list">
        ${line("yes", c.yes, fallback.yes)}
        ${line("no", c.no, fallback.no)}
        ${line("expiry", c.expiry, fallback.expiry)}
        ${line("scope", scopeText(c.scope, fallback.scope), fallback.scope)}
      </ul>
    </div>`;
}

// convenience for card renderers holding the raw relay payload:
// normalize + render in one call. opts: {nodeId, fmtTime}.
export function consequenceHtml(payload, kind, opts = {}) {
  const safeOpts = isObj(opts) ? opts : {};
  return consequenceBlockHtml(
    normalizeConsequence(payload, kind, { nodeId: safeOpts.nodeId }),
    normalizeAskCount(payload),
    { fmtTime: safeOpts.fmtTime, dedupeKey: dedupeKeyOf(payload),
      coalescedInto: coalescedIntoOf(payload) });
}
