/**
 * Every draft reference the page renders becomes a link to its clause of -04.
 * This pins what counts as a reference; tests/e2e/run.mjs sweeps the rendered
 * page for any left as plain text and checks every anchor exists in -04.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { splitSectionRefs, hasSectionRef } from '../src/section-links.js';
import { draftAnchors } from './support/draft-anchors.js';

const refs = (t) => splitSectionRefs(t).filter((p) => typeof p !== 'string');

describe('draft references in running text', () => {
  it('finds §N and keeps the text around it', () => {
    expect(splitSectionRefs('REFUSED · ERR_DELEGATION_BINDING · §10.6 · 2026-11-27T00:00:00Z')).toEqual([
      'REFUSED · ERR_DELEGATION_BINDING · ',
      { text: '§10.6', anchor: 'section-10.6', section: '10.6' },
      ' · 2026-11-27T00:00:00Z',
    ]);
  });

  it('a trailing full stop or colon is not part of the number', () => {
    expect(refs('see §10.4.').map((r) => r.anchor)).toEqual(['section-10.4']);
    expect(refs('§10.6: six checks, in order').map((r) => r.anchor)).toEqual(['section-10.6']);
  });

  it('every reference in a list or range is its own link', () => {
    expect(refs('(§9.1, §9.2, §9.4, §19.2)').map((r) => r.section)).toEqual(['9.1', '9.2', '9.4', '19.2']);
    expect(refs('§13.1-§13.3').map((r) => r.section)).toEqual(['13.1', '13.3']);
  });

  it('"Section N" and "Appendix X" link too', () => {
    expect(refs('MUST revoke, under Section 14, every agent')).toEqual([{ text: 'Section 14', anchor: 'section-14', section: '14' }]);
    expect(refs('the vectors in Appendix A')).toEqual([{ text: 'Appendix A', anchor: 'appendix-A', section: 'A' }]);
  });

  it('a section of an RFC is not a section of the draft', () => {
    expect(refs('certificate (RFC 5280 §4.2); a validator')).toEqual([]);
    expect(refs('RFC 5280, §4.2.1.10')).toEqual([]);
    expect(refs('Section 4.2 of RFC 5280')).toEqual([]);
    expect(refs('Section 4.2 of [RFC5280]')).toEqual([]);
    // ...but a draft reference beside one still links.
    expect(refs('RFC 5280 §4.2 and the §7.1 floor').map((r) => r.section)).toEqual(['7.1']);
  });

  it('plain text with no reference comes back as it was', () => {
    expect(splitSectionRefs('ALL STAGES PASSED')).toEqual(['ALL STAGES PASSED']);
    expect(hasSectionRef('a section-lede, Table 6')).toBe(false);
  });
});

describe('the static page', () => {
  const anchors = draftAnchors();

  it('every § reference in page.html names a section of -04', () => {
    const html = readFileSync(new URL('../page.html', import.meta.url), 'utf8')
      .replace(/<!--[\s\S]*?-->/g, '').replace(/<style[\s\S]*?<\/style>/g, '')
      .replace(/&sect;/g, '§').replace(/&nbsp;/g, ' ');
    const found = refs(html);
    expect(found.length).toBeGreaterThan(5);
    const missing = found.filter((r) => !anchors.has(r.anchor)).map((r) => r.text);
    expect(missing).toEqual([]);
  });

  it('the header draft link opens the formatted -04 HTML', () => {
    const html = readFileSync(new URL('../page.html', import.meta.url), 'utf8');
    expect(html).toMatch(/<a id="draft-link" href="https:\/\/www\.ietf\.org\/archive\/id\/draft-tonyai-a2a-trust-04\.html"/);
  });
});
