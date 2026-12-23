/**
 * The end of the page before the footer: Further reading, then Related demos.
 *
 * This page draws its footer in TypeScript, so a static block in index.html could only stand after
 * the footer. The two blocks are rendered here instead, from the same data that
 * scripts/reading-sync.mjs writes into README.md (src/reading.json and src/related.json), and with
 * the markup that script makes, copied from it. Change the markup there first, then here.
 */

import records from '../reading.json';
import related from '../related.json';

interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly note: string;
}

interface RelatedLab {
  readonly id: string;
  readonly title: string;
}

const ENTITIES: Readonly<Record<string, string>> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
const escape = (text: string): string => String(text).replace(/[&<>"']/g, (char) => ENTITIES[char] ?? char);

const reference = (r: ReadingRecord): { url: string; label: string } => {
  if (r.doi) return { url: `https://doi.org/${r.doi}`, label: `doi:${r.doi}` };
  if (!r.officialSource?.startsWith('https://') || !r.noDoiReason || !r.linkLabel) throw new Error(`Missing official source metadata: ${r.label}`);
  return { url: r.officialSource, label: r.linkLabel };
};

const intro = 'The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.';

const items = (records as readonly ReadingRecord[]).map((r) => {
  const link = reference(r);
  return `      <li><strong>${escape(r.label)}.</strong> ${escape(r.citation)} <a href="${escape(link.url)}" target="_blank" rel="noopener noreferrer">${escape(link.label)}</a>. ${escape(r.note)}</li>`;
}).join('\n');
const html = `<section id="further-reading" aria-labelledby="further-reading-title">
    <h2 id="further-reading-title">Further reading</h2>
    <p>${escape(intro)}</p>
    <ul role="list">
${items}
    </ul>
  </section>`;

const labUrl = (d: RelatedLab): string => `https://systemslibrarian.github.io/crypto-lab-${d.id}/`;
const relatedHtml = `<nav class="related-demos" aria-labelledby="related-demos-title">
    <h2 id="related-demos-title">Related demos</h2>
    <ul role="list">
${(related as readonly RelatedLab[]).map((d) => `      <li><a href="${escape(labUrl(d))}">${escape(d.title)}</a></li>`).join('\n')}
    </ul>
  </nav>`;

/** Further reading and Related demos, in that order, to stand after `<main>` and before the footer. */
export function readingBlocks(): Element[] {
  const template = document.createElement('template');
  template.innerHTML = `${html}\n\n${relatedHtml}`;
  return Array.from(template.content.children);
}
