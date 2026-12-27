// ssh proposal card (phase 3.5 temporary full shell): pure html
// builder, no dom, no fetch — app.js binds the buttons, node tests
// pin the wording. rendered only from the parsed canonical bytes
// (plus the derived fingerprint), so what oz reads is what he signs.
//
// the honest scope is the card's job (spec section 5): this is a
// full user shell as oz. no command parsing, no argv allowlist, no
// filesystem confinement — scoping is ttl + purpose + audit + key
// expiry, nothing else. transport hygiene (tailnet source, no
// forwarding, sshd expiry-time) is listed as exactly that, never
// dressed up as confinement.

import { consequenceHtml } from "./consequence.js";

const esc = (s) => String(s).replace(/[&<>"']/g,
  (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

// human ttl beside the raw seconds: 3600 -> "1h (3600s)".
export function fmtSshDuration(seconds) {
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  const parts = [];
  if (h) parts.push(`${h}h`);
  if (m) parts.push(`${m}m`);
  if (s || !parts.length) parts.push(`${s}s`);
  return `${parts.join(" ")} (${seconds}s)`;
}

// ssh: parsed canonical object. opts: {payload, nodeId,
// proposalExpiresAt, canonicalHash, answered, fingerprint,
// fmtTime} — fmtTime formats an rfc3339 string for display
// (app.js owns locale formatting); fingerprint is derived
// page-side from public_key, never relayed; payload is the raw
// relay payload, read only for the consequence line + asked-
// again badge (consequence.js) — absent/malformed falls back to
// the ssh template and never blocks the card.
export function sshCardHtml(ssh, opts) {
  const fmtTime = opts.fmtTime || ((rfc) => rfc);
  return `
    ${opts.answered ? `<div class="banner">this proposal already has an
      answer in the mailbox. answering again replaces it until the agent
      collects it; the agent burns the nonce on whatever it processes.</div>` : ""}
    <div class="banner red"><strong>ssh: full user shell as
      ${esc(ssh.user)}.</strong> approving authorizes one temporary
      ed25519 key for a real shell on ${esc(opts.nodeId)} — no command
      parsing, no argv allowlist, no filesystem confinement. anyone
      holding the temporary private key during the window has
      ${esc(ssh.user)}'s shell over the tailnet. scoping is ttl +
      purpose + audit + key expiry, nothing else. this is not a file
      grant and not an exec allowlist — read the purpose and the ttl
      before you tap anything.</div>
    ${consequenceHtml(opts.payload, "ssh",
      { nodeId: opts.nodeId, fmtTime })}
    <div class="card danger-zone">
      <h2>ssh proposal</h2>
      <dl class="scope">
        <dt>purpose (reason, tacitus in chat first)</dt>
        <dd class="reason">${esc(ssh.reason)}</dd>
        <dt>node</dt><dd class="mono">${esc(opts.nodeId)}</dd>
        <dt>login user</dt><dd class="mono">${esc(ssh.user)}</dd>
        <dt>ttl (shell window)</dt>
        <dd>${esc(fmtSshDuration(ssh.ttl_seconds))}</dd>
        <dt>key expires (grant expiry)</dt>
        <dd>${esc(fmtTime(ssh.expires_at))}</dd>
        <dt>proposal expires (answer by)</dt>
        <dd>${esc(fmtTime(opts.proposalExpiresAt))}
          · <span class="countdown" id="countdown"></span></dd>
        <dt>requested starting directory (cwd)</dt>
        <dd><div class="path">${esc(ssh.cwd)}</div>
          <p class="mut">declared intent, audited with the grant — not
          enforced. sshd cannot force an initial cwd without breaking
          non-interactive commands and scp/sftp, so the shell can cd
          anywhere ${esc(ssh.user)} can.</p></dd>
        <dt>temporary key fingerprint</dt>
        <dd class="mono hash-full">${esc(opts.fingerprint)}</dd>
        <dt>public key (the signed key)</dt>
        <dd class="mono hash-full">${esc(ssh.public_key)}</dd>
        <dt>issued</dt><dd>${esc(fmtTime(ssh.issued_at))}</dd>
        <dt>ssh id</dt><dd class="mono">${esc(ssh.id)}</dd>
        <dt>canonical hash</dt>
        <dd class="mono">${esc(String(opts.canonicalHash).slice(0, 16))}…</dd>
      </dl>
      <h3>transport restrictions (hygiene, not confinement)</h3>
      <ul>
        <li>tailnet source only: the key line carries
          <span class="mono">from="100.64.0.0/10"</span>, so sshd
          refuses this key from outside the tailnet address range.</li>
        <li>no forwarding: <span class="mono">no-agent-forwarding</span>,
          <span class="mono">no-port-forwarding</span>, and
          <span class="mono">no-X11-forwarding</span> on the key line.</li>
        <li>key expiry in sshd itself: <span class="mono">expiry-time</span>
          makes sshd refuse the key after ${esc(ssh.expires_at)} even
          if the agent is down; the agent also removes the key line
          and kills sessions at expiry or revoke.</li>
        <li>one ephemeral key for this grant only — a standing key is
          never authorized by this mechanism, and the private key
          never transits the relay, this page, or the agent.</li>
        <li>audit proves who connected when, with which key, for the
          stated purpose — sshd does not log commands in an
          interactive shell, and this design does not pretend
          otherwise.</li>
      </ul>
    </div>

    <div class="signing">you are signing <strong>exactly this ssh
      grant</strong>: a full shell as <span class="mono">${esc(ssh.user)}</span>
      on ${esc(opts.nodeId)} for ${esc(fmtSshDuration(ssh.ttl_seconds))},
      key <span class="mono">${esc(opts.fingerprint)}</span>, until
      ${esc(ssh.expires_at)}, for the purpose above. no narrowing for
      ssh: a different key, user, cwd, or ttl needs a fresh
      proposal.</div>
    <button id="approve-btn" class="danger">approve ssh shell with passkey</button>

    <div class="card">
      <h2>deny</h2>
      <label for="denial-text">why (optional, signed with the denial)</label>
      <textarea id="denial-text" maxlength="512"
        placeholder="not now — ask after iop"></textarea>
      <button id="deny-btn" class="deny">deny with passkey</button>
      <p class="mut">a signed denial tells the agent no, in writing.
      silence also denies: the proposal expires on its own and no key
      is authorized.</p>
    </div>`;
}
