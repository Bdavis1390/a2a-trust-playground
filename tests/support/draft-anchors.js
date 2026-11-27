/**
 * The fragment ids the posted -04 HTML carries: `section-N` for every numbered
 * section and `appendix-X` for every appendix, read from the posted text in
 * `docs/draft/` (xml2rfc derives both from the same headings).
 */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

export const DRAFT_TXT = fileURLToPath(
  new URL('../../docs/draft/draft-tonyai-a2a-trust-04.txt', import.meta.url),
);
export const DRAFT_HTML = 'https://www.ietf.org/archive/id/draft-tonyai-a2a-trust-04.html';

export function draftAnchors() {
  const text = readFileSync(DRAFT_TXT, 'utf8');
  // The body, not the table of contents: the second "1.  Introduction".
  const body = text.slice(text.indexOf('1.  Introduction', text.indexOf('1.  Introduction') + 10));
  const ids = new Set();
  for (const m of body.matchAll(/^([0-9]+(?:\.[0-9]+)*)\.\s+[A-Z]/gm)) ids.add(`section-${m[1]}`);
  for (const m of body.matchAll(/^(?:Appendix\s+)?([A-Z](?:\.[0-9]+)*)\.\s+[A-Z]/gm)) ids.add(`appendix-${m[1]}`);
  return ids;
}
