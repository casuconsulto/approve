// push payload handling for the approve doorbell (phase 2b.1 slice C).
//
// classic script, not a module: sw.js pulls it in with importScripts
// because module service workers are not safe on ios safari yet.
// node tests load this same file in a vm context, so what is tested
// is byte-for-byte what the service worker runs.
//
// contract (relay slice implements): push payload json
// {title, body, url, request_id, expires_at}. the notification is a
// doorbell only — it carries no authority and no scope detail beyond
// what the relay chose to put in title/body; the proposal itself is
// fetched and cross-checked by the page after the tap.
(function (global) {
  "use strict";

  var DEFAULT_TITLE = "approval requested";
  var DEFAULT_BODY = "tacitus proposed a grant. tap to review — " +
    "nothing is approved until your passkey signs.";

  // only same-origin urls are ever opened from a notification; a
  // payload pointing elsewhere (buggy or hostile relay) lands on "/".
  function safeUrl(raw, origin) {
    if (typeof raw !== "string" || raw === "") return "/";
    try {
      var u = new URL(raw, origin);
      if (u.origin !== origin) return "/";
      return u.pathname + u.search + u.hash;
    } catch (e) {
      return "/";
    }
  }

  // parse the raw push data (string or null) into notification fields.
  // malformed payloads still ring the bell with generic text: a push
  // arrived, something wants approval, the page will sort out truth.
  function parsePushPayload(rawText, origin, nowMs) {
    var data = null;
    if (typeof rawText === "string" && rawText !== "") {
      try { data = JSON.parse(rawText); } catch (e) { data = null; }
    }
    if (!data || typeof data !== "object") data = {};
    var title = typeof data.title === "string" && data.title !== ""
      ? data.title : DEFAULT_TITLE;
    var body = typeof data.body === "string" && data.body !== ""
      ? data.body : DEFAULT_BODY;
    var requestId = typeof data.request_id === "string" && data.request_id !== ""
      ? data.request_id : null;
    var expiresAt = typeof data.expires_at === "string" ? data.expires_at : null;
    var expired = false;
    if (expiresAt) {
      var t = Date.parse(expiresAt);
      if (!isNaN(t) && typeof nowMs === "number" && t <= nowMs) expired = true;
    }
    if (expired) {
      // a doorbell for a dead proposal would send oz to a 404 page
      // with no context; say so on the notification itself.
      title = "approval request expired";
      body = "the proposal timed out before this landed. nothing was " +
        "granted; re-ask tacitus in chat if it still matters.";
    }
    return {
      title: title,
      body: body,
      url: safeUrl(data.url, origin),
      requestId: requestId,
      expiresAt: expiresAt,
      expired: expired,
      // one notification per request: a re-push replaces, not stacks.
      tag: requestId ? "approve-" + requestId : "approve",
    };
  }

  global.ApprovePush = { parsePushPayload: parsePushPayload, safeUrl: safeUrl };
})(typeof self !== "undefined" ? self : globalThis);
