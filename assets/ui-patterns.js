// shared interface patterns (oz dec 18 2026 15:13 cst;
// spec: ~/workspace/specs/interface-patterns.md).
//
// expandable settings: any settings area with more than 2-3
// items goes in an expandable area, collapsed by default, and
// clicking its heading expands/collapses it. 2-3 items or
// fewer stay open and visible — no click tax for a lone
// button. native <details>/<summary> carries it: heading
// click, keyboard, and screen-reader semantics come free, no
// js state to lose on re-render. the chevron is a shape cue,
// never color alone.
//
// usage: expandableHtml({ heading, bodyHtml, esc }) — heading
// is escaped here, bodyHtml is the caller's already-escaped
// markup. open: true only when the area is the point of the
// page (a deep link lands on it), not for settings at rest.

export function expandableHtml({ heading, bodyHtml, esc, open = false,
    className = "" }) {
  return `<details class="expandable${className ? " " + className : ""}"${
    open ? " open" : ""}>
    <summary class="expandable-heading">
      <h3 class="deck-heading">${esc(heading)}</h3>
      <span class="expandable-chevron" aria-hidden="true">▸</span>
    </summary>
    <div class="expandable-body">${bodyHtml}</div>
  </details>`;
}
