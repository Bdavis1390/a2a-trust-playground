/**
 * Draft references in running text: "§10.6", "Section 14", "Appendix A".
 *
 * The page cites the draft everywhere: refusal details, panel hints, the
 * certificate view, audit reasons. Every one of those should open the draft at
 * the clause it names, so the page turns them into links in one place rather
 * than string by string. This module only FINDS them; app.js builds the links.
 *
 * A section of another document is not a section of the draft: "RFC 5280 §4.2"
 * and "Section 4.2 of RFC 5280" stay plain text.
 */

const REF = /§(\d+(?:\.\d+)*)|\bSection[\s ]+(\d+(?:\.\d+)*)|\bAppendix[\s ]+([A-Z](?:\.\d+)*)\b/g;

/** "RFC 5280 §", "RFC 5280, §", "RFC 5280's §" just before a match. */
const RFC_BEFORE = /RFC[\s ]*\d+(?:'s)?[\s ,]*$/;
/** "Section 4.2 of RFC 5280", "Section 4.2 of [RFC5280]" just after a match. */
const RFC_AFTER = /^[\s ]+of[\s ]+\[?RFC/;

/**
 * Split text into plain strings and references. A reference is
 * `{ text, anchor, section }`: `anchor` is the fragment id in the draft's HTML
 * (`section-10.6`, `appendix-A`), `section` the number or letter it names.
 */
export function splitSectionRefs(text) {
  const out = [];
  let last = 0;
  for (const m of String(text).matchAll(REF)) {
    const [whole, sym, word, appendix] = m;
    const before = text.slice(Math.max(0, m.index - 16), m.index);
    const after = text.slice(m.index + whole.length, m.index + whole.length + 12);
    if (sym && RFC_BEFORE.test(before)) continue;
    if (word && RFC_AFTER.test(after)) continue;
    if (m.index > last) out.push(text.slice(last, m.index));
    out.push(appendix
      ? { text: whole, anchor: `appendix-${appendix}`, section: appendix }
      : { text: whole, anchor: `section-${sym ?? word}`, section: sym ?? word });
    last = m.index + whole.length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

/** Whether the text holds at least one draft reference. */
export const hasSectionRef = (text) => splitSectionRefs(text).some((p) => typeof p !== 'string');
