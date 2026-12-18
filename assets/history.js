// approval history explorer (oz dec 18 2026 15:13 cst;
// ledger spec: ~/workspace/specs/approval-history.md).
//
// read-only lookback over the casu-mcp approval ledger
// (GET /approvals/v1/history) plus the still-pending tail of
// it. history entries have no answer/edit/delete controls,
// ever — auditing, not editing. the one action offered is a
// deep link on a still-pending, unexpired entry, out to the
// surface that can actually answer it: local-agent proposals
// to /?request=<id> (passkey signing, unchanged), deck/bus
// cards to /?deck=<id>.
//
// auth is the existing approve session: the relay-issued
// bearer (passcode or passkey login) is the deck_cards
// session, which the ledger already accepts as the phone
// surface principal — no second credential, no new route.
//
// ledger shape: one row per event, a proposal appends a
// pending event and its resolution appends a second event
// with a higher seq. current state per id is therefore the
// highest-seq event, and "pending" means latest event still
// pending — filtering server-side by resolution=pending
// would also return proposals that later resolved, so
// resolution filtering happens here over the merged view.
// kind filtering is server-side (it pages correctly).

import { expandableHtml } from "./ui-patterns.js";

export const HISTORY_API =
  "https://mcp.casuconsulto.click/approvals/v1";
export const HISTORY_PAGE = 100;
export const HISTORY_KINDS = [
  "grant", "update", "exec", "ssh", "approval", "dialogue",
];
export const HISTORY_RESOLUTIONS = [
  "pending", "approved", "denied", "expired", "refused",
];
// kinds whose pending entry is signable at /?request=<id>;
// approval/dialogue are deck/bus cards at /?deck=<id>.
const REQUEST_KINDS = ["grant", "update", "exec", "ssh"];
const DECK_KINDS = ["approval", "dialogue"];

// --- pure: merge + pending + links -----------------------------------------

// raw events (any order) -> one entry per id, highest seq
// wins, newest first.
export function mergeLatest(entries) {
  const byId = new Map();
  for (const entry of Array.isArray(entries) ? entries : []) {
    if (!entry || typeof entry.id !== "string" || entry.id === "") {
      continue;
    }
    const prev = byId.get(entry.id);
    if (!prev || (entry.seq ?? 0) > (prev.seq ?? 0)) {
      byId.set(entry.id, entry);
    }
  }
  return [...byId.values()]
    .sort((a, b) => (b.seq ?? 0) - (a.seq ?? 0));
}

export function isPending(entry) {
  return !!entry && entry.resolution === "pending";
}

export function isPastExpiry(entry, nowMs) {
  const exp = entry ? Date.parse(entry.expires_at) : NaN;
  return !Number.isNaN(exp) && exp <= nowMs;
}

// where a pending entry can still be answered, or null:
// resolved, past expiry, or a kind with no answering surface
// here gets no link — history never fakes an action.
export function pendingLink(entry, nowMs) {
  if (!isPending(entry) || isPastExpiry(entry, nowMs)) return null;
  if (REQUEST_KINDS.includes(entry.kind)) {
    return { href: "/?request=" + encodeURIComponent(entry.id),
      label: "open proposal — sign with passkey" };
  }
  if (DECK_KINDS.includes(entry.kind)) {
    return { href: "/?deck=" + encodeURIComponent(entry.id),
      label: "open card — answer here" };
  }
  return null;
}

// --- pure: query + filter ----------------------------------------------------

export function historyQuery({ before = null, kind = "",
    limit = HISTORY_PAGE } = {}) {
  const params = new URLSearchParams();
  params.set("limit", String(limit));
  if (before !== null && before !== undefined) {
    params.set("before", String(before));
  }
  if (kind) params.set("kind", kind);
  return "/history?" + params.toString();
}

// client-side over the merged view: resolution is current
// state (see header), text search spans the audit fields.
export function filterEntries(entries, { resolution = "",
    query = "" } = {}) {
  const q = query.trim().toLowerCase();
  return (Array.isArray(entries) ? entries : []).filter((entry) => {
    if (resolution && entry.resolution !== resolution) return false;
    if (!q) return true;
    const haystack = [entry.title, entry.scope_summary, entry.kind,
      entry.class, entry.origin, entry.id, entry.answered_via]
      .filter((v) => typeof v === "string").join(" ").toLowerCase();
    return q.split(/\s+/).every((word) => haystack.includes(word));
  });
}

// --- pure: wording + entry html ----------------------------------------------

export function fmtWhen(iso, nowMs) {
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return "";
  const secs = Math.round((nowMs - t) / 1000);
  let rel;
  if (secs < 0) rel = "in " + fmtSpan(-secs);
  else if (secs < 45) rel = "just now";
  else rel = fmtSpan(secs) + " ago";
  const d = new Date(t);
  const pad = (n) => String(n).padStart(2, "0");
  const abs = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-` +
    `${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  return `${rel} · ${abs}`;
}

function fmtSpan(secs) {
  if (secs < 90) return `${secs}s`;
  if (secs < 3600) return `${Math.max(1, Math.floor(secs / 60))}m`;
  if (secs < 86400) return `${Math.floor(secs / 3600)}h`;
  return `${Math.floor(secs / 86400)}d`;
}

export function resolutionLabel(entry, nowMs) {
  if (isPending(entry) && isPastExpiry(entry, nowMs)) {
    return "pending · past expiry";
  }
  return entry.resolution || "unknown";
}

function entryChips(entry, esc, nowMs) {
  const bits = [entry.kind, entry.class,
    resolutionLabel(entry, nowMs)]
    .filter((b) => typeof b === "string" && b !== "");
  return bits.map((b) => `<span class="chip">${esc(b)}</span>`).join("");
}

function entryDetailHtml(entry, esc, nowMs) {
  const rows = [
    ["scope", entry.scope_summary],
    ["origin", entry.origin],
    ["requested", fmtWhen(entry.requested_at, nowMs)],
    ["expires", entry.expires_at
      ? fmtWhen(entry.expires_at, nowMs) : ""],
    ["resolved", entry.resolved_at
      ? fmtWhen(entry.resolved_at, nowMs) : ""],
    ["answered via", entry.answered_via],
    ["id", entry.id],
    ["ledger seq", entry.seq === undefined ? "" : String(entry.seq)],
  ].filter(([, v]) => typeof v === "string" && v !== "");
  const link = pendingLink(entry, nowMs);
  return `
    ${entry.scope_summary
      ? `<p class="deck-body">${esc(entry.scope_summary)}</p>` : ""}
    <dl class="scope history-detail">
      ${rows.map(([k, v]) =>
        `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("")}
    </dl>
    ${link ? `<a class="history-open" href="${esc(link.href)}">${
      esc(link.label)}</a>` : ""}`;
}

// past entries collapse to a heading row (click expands the
// audit detail); pending entries render open with their
// answering link visible — the pending list is short and
// time-sensitive, the history is neither.
export function historyEntryHtml(entry, esc, nowMs) {
  const title = entry.title || "(untitled)";
  if (isPending(entry)) {
    return `<div class="deck-item history-entry pending">
      <span class="deck-item-title">${esc(title)}</span>
      <span class="deck-meta">${entryChips(entry, esc, nowMs)}</span>
      <span class="mut">requested ${
        esc(fmtWhen(entry.requested_at, nowMs))}</span>
      ${entryDetailHtml(entry, esc, nowMs)}
    </div>`;
  }
  return `<details class="deck-item history-entry">
    <summary class="history-summary">
      <span class="deck-item-title">${esc(title)}</span>
      <span class="deck-meta">${entryChips(entry, esc, nowMs)}</span>
      <span class="mut">${esc(fmtWhen(
        entry.resolved_at || entry.requested_at, nowMs))}${
        entry.answered_via
          ? " · via " + esc(entry.answered_via) : ""}</span>
    </summary>
    ${entryDetailHtml(entry, esc, nowMs)}
  </details>`;
}

// --- dom surface ---------------------------------------------------------------
// fetchHistory(path) -> {status, body} with the approve
// session bearer attached (deck.js owns the token);
// onUnauthorized() runs on 401 (session expired -> login).

export function initHistoryExplorer({ el, fetchHistory, esc,
    onUnauthorized }) {
  if (!el) return;
  let raw = [];            // raw events as loaded, newest first
  let nextBefore = null;   // pagination cursor, null = no more
  let kind = "";
  let resolution = "";
  let query = "";
  let loaded = false;
  let loading = false;
  let error = "";

  el.innerHTML = expandableHtml({
    heading: "approval history + pending",
    esc,
    bodyHtml: `
      <p class="mut">every approval the api routed — proposals,
      deck cards, resolutions — newest first. read-only audit:
      nothing here edits, deletes, or answers. a still-pending
      entry links out to where it can be answered.</p>
      <div class="history-filters">
        <label>kind
          <select id="history-kind">
            <option value="">all kinds</option>
            ${HISTORY_KINDS.map((k) =>
              `<option value="${k}">${k}</option>`).join("")}
          </select></label>
        <label>resolution
          <select id="history-resolution">
            <option value="">all resolutions</option>
            ${HISTORY_RESOLUTIONS.map((r) =>
              `<option value="${r}">${r}</option>`).join("")}
          </select></label>
        <label>search
          <input type="text" id="history-search"
            autocomplete="off" autocapitalize="none"
            spellcheck="false" placeholder="title, scope, class, id…">
        </label>
      </div>
      <button id="history-refresh" type="button">refresh</button>
      <p class="mut" id="history-status"></p>
      <div id="history-list"></div>
      <button id="history-more" type="button" hidden>
        load older</button>`,
  });

  const listEl = el.querySelector("#history-list");
  const statusEl = el.querySelector("#history-status");
  const moreBtn = el.querySelector("#history-more");

  function render() {
    const nowMs = Date.now();
    const merged = mergeLatest(raw);
    const shown = filterEntries(merged, { resolution, query });
    const pending = shown.filter(isPending);
    const past = shown.filter((e) => !isPending(e));
    if (error) {
      listEl.innerHTML = `<div class="banner red">${esc(error)}</div>`;
    } else if (!loaded) {
      listEl.innerHTML = `<p class="mut">loading…</p>`;
    } else if (!shown.length) {
      listEl.innerHTML = `<p class="mut">nothing matches${
        merged.length ? " in what's loaded" : ""}. the ledger
        starts at its dec 17 deploy — older approvals were
        in-memory and can't be backfilled.</p>`;
    } else {
      listEl.innerHTML = `
        ${pending.length
          ? `<h4 class="deck-heading">pending (${pending.length})</h4>`
            + pending.map((e) => historyEntryHtml(e, esc, nowMs)).join("")
          : ""}
        ${past.length
          ? `<h4 class="deck-heading">past (${past.length})</h4>`
            + past.map((e) => historyEntryHtml(e, esc, nowMs)).join("")
          : ""}`;
    }
    statusEl.textContent = loaded && !error
      ? `showing ${shown.length} of ${merged.length} loaded` +
        (nextBefore !== null ? " — older entries exist" : "") + "."
      : "";
    moreBtn.hidden = nextBefore === null || !!error;
    moreBtn.disabled = loading;
  }

  async function load(reset) {
    if (loading) return;
    loading = true;
    render();
    const { status: code, body } = await fetchHistory(historyQuery({
      before: reset ? null : nextBefore, kind,
    }));
    loading = false;
    if (code === 401) { onUnauthorized(); return; }
    if (code !== 200 || !body || !Array.isArray(body.entries)) {
      error = code === 0
        ? "history unreachable — the api didn't answer. " +
          "approvals themselves are unaffected; retry may work."
        : `history load failed (${code}). approvals themselves ` +
          "are unaffected; retry may work.";
      loaded = true;
      render();
      return;
    }
    error = "";
    loaded = true;
    raw = reset ? body.entries : raw.concat(body.entries);
    nextBefore = typeof body.next_before === "number"
      ? body.next_before : null;
    render();
  }

  // lazy: first expand loads, so the home page pays nothing
  // for history oz isn't looking at.
  el.querySelector("details.expandable")
    .addEventListener("toggle", (event) => {
      if (event.target.open && !loaded) load(true);
    });
  el.querySelector("#history-refresh")
    .addEventListener("click", () => load(true));
  moreBtn.addEventListener("click", () => load(false));
  el.querySelector("#history-kind")
    .addEventListener("change", (event) => {
      kind = event.target.value;
      load(true); // kind pages server-side: start over
    });
  el.querySelector("#history-resolution")
    .addEventListener("change", (event) => {
      resolution = event.target.value;
      render();
    });
  el.querySelector("#history-search")
    .addEventListener("input", (event) => {
      query = event.target.value;
      render();
    });
  render();
}
