/**
 * The page shell: hero, plain-language intro, honest scoping, and the tabs.
 * Further reading, Related demos and the scripture footer are static in
 * `index.html`, inside `#app`; this shell is placed in front of them.
 *
 * Panels render LAZILY on first activation and are `hidden` until then, so
 * what a reader arrives at is one panel, not eight. That is also what makes
 * the accessibility gate meaningful: it has to drive the real controls to
 * reach a panel, exactly as a reader does, instead of stripping `hidden` and
 * scanning a rendering nobody ever sees.
 */

import { el, para } from './dom.ts';
import { renderChainPanel } from './panels/chain.ts';
import { renderBreakPanel } from './panels/break.ts';
import { renderInsecurePanel } from './panels/insecure.ts';
import { renderWalkPanel } from './panels/walk.ts';
import { renderNsec3Panel } from './panels/nsec3.ts';
import { renderOnlinePanel } from './panels/online.ts';
import { renderRolloverPanel } from './panels/rollover.ts';
import { mountDnssecChainChallenge } from '../student-challenge.ts';

interface TabSpec {
  readonly id: string;
  readonly label: string;
  readonly render: (host: HTMLElement) => void | Promise<void>;
}

const TABS: readonly TabSpec[] = [
  { id: 'chain', label: 'Build the chain', render: renderChainPanel },
  { id: 'break', label: 'Break each link', render: renderBreakPanel },
  { id: 'insecure', label: 'No DS: insecure', render: renderInsecurePanel },
  { id: 'walk', label: 'Walk the zone', render: renderWalkPanel },
  { id: 'nsec3', label: 'NSEC3 guessing', render: renderNsec3Panel },
  { id: 'online', label: 'Denial on demand', render: renderOnlinePanel },
  { id: 'rollover', label: 'Key rollover', render: renderRolloverPanel },
  { id: 'challenge', label: 'Challenge', render: renderChallengePanel },
];
const CHALLENGE = TABS.length - 1;

/** Mounted once, like every panel, so a student's program survives a change of tab. */
function renderChallengePanel(host: HTMLElement): void {
  const panel = el('div', { id: 'challenge' });
  host.append(panel);
  mountDnssecChainChallenge(panel);
}

/** Addresses that open the Challenge. The last two are names that earlier catalog links used. */
function isChallengeLink(hash: string): boolean {
  return hash.startsWith('#share=') || ['#challenge', '#student-adversary', '#attack-challenge'].includes(hash);
}

function setHash(hash: string): void {
  history.replaceState(null, '', `${location.pathname}${location.search}${hash}`);
}

function hero(): HTMLElement {
  return el('div', { class: 'cl-hero' }, [
    el('div', { class: 'cl-hero-main' }, [
      el('h1', { class: 'cl-hero-title', text: 'DNSSEC Chain' }),
      el('p', { class: 'cl-hero-sub', text: 'Authenticated denial · RFC 4034 · RFC 5155' }),
      el('p', {
        class: 'cl-hero-desc',
        text:
          'Validates a real chain from the IANA root trust anchor to a signed answer, then turns NSEC’s proof that a name does not exist into a complete list of the names that do.',
      }),
    ]),
    el('aside', { class: 'cl-hero-why', 'aria-label': 'Why it matters' }, [
      el('span', { class: 'cl-hero-why-label', text: 'WHY IT MATTERS' }),
      el('p', {
        class: 'cl-hero-why-text',
        text:
          'DNS decides where your traffic goes before any certificate is checked. DNSSEC is the second trust hierarchy that answers for it — and the proofs it uses to say “no” were what let anyone read a private zone out of a public nameserver.',
      }),
    ]),
  ]);
}

/** The link that opens the Challenge, the last tab. */
function challengeCallout(): HTMLElement {
  return el('aside', { class: 'challenge-callout', 'aria-label': 'Student challenge' }, [
    el('a', { href: '#challenge', text: '🎯 Challenge — write your own attack in Python and measure it →' }),
  ]);
}

function intro(): HTMLElement {
  return el('section', { class: 'intro', 'aria-labelledby': 'intro-heading' }, [
    el('h2', { id: 'intro-heading', text: 'What this is, in plain language' }),
    para(
      'When you type a name, something has to tell your computer which address it belongs to. DNS provides that information. A resolver can receive records for which it has no cryptographic proof of origin.'
    ),
    para(
      'DNSSEC authenticates signed record sets when the resolver can validate a chain from a configured trust anchor. A signed alias authenticates the alias itself. If its destination is in an unsigned zone, the destination address is still unauthenticated. This is a completely separate trust system from the certificates your browser checks; the two share no keys and no authorities.'
    ),
    para(
      'The hard part is signing a NEGATIVE. A zone cannot sign “that name does not exist” for every name that does not exist — there are infinitely many. So it signs the GAPS between the names that do exist, and hands you the neighbours as proof. That works, and it is also a directory. Following the gaps is the fourth tab, and it is the thing to look at first.'
    ),
  ]);
}

function scopeNote(): HTMLElement {
  return el('section', { class: 'scope-note', 'aria-label': 'Scope and honesty' }, [
    el('p', {}, [
      el('strong', { text: 'Not production crypto — a teaching demo. ' }),
      'The signatures are real: WebCrypto verifies RSASHA256 and ECDSA P-256, ',
      el('code', { text: '@noble/curves' }),
      ' verifies Ed25519, and every RFC known-answer test in the repository passes. The real-world chain is a ',
      el('strong', { text: 'pinned capture' }),
      ' taken with ',
      el('code', { text: 'dig' }),
      ' and committed to the repository — nothing here queries DNS at run time, and it is validated against the instant it was captured.',
    ]),
    el('p', {}, [
      el('strong', { text: 'What it does NOT prove. ' }),
      'A green result here says these particular records verified under these particular keys at a chosen instant. It says nothing about whether the answer is the one you wanted, whether the zone operator is honest, or whether the name is safe to visit. DNSSEC authenticates ',
      el('em', { text: 'origin and integrity' }),
      ' and never confidentiality: queries and answers travel in the clear whether or not they validate, which is why DNS-over-HTTPS and DNS-over-TLS exist as separate mechanisms.',
    ]),
    el('p', { id: 'ech-note' }, [
      el('strong', { text: 'One cross-link, stated carefully. ' }),
      'Encrypted ClientHello publishes its configuration in a DNS HTTPS or SVCB record, so it is often assumed to be built on this chain. It is not. RFC 9849 section 10.2 specifies that ECH "supports delivery of configurations through the DNS using SVCB or HTTPS records without requiring any verifiable authenticity or provenance information", and names DNSSEC and encrypted DNS transport as two separate defences against DNS tampering — ECH gets its authenticity from the TLS certificate for the configuration\u2019s public name. DNSSEC is an available protection for the ECHConfig, not the source of its authenticity.',
    ]),
    el('p', {}, [
      el('strong', { text: 'Caching in production. ' }),
      'A validating resolver must keep track of whether it authenticated cached records. Data retained for troubleshooting with checking disabled must be segregated or sharply time-limited and must not be reused to satisfy a later query that requires validation. Obtain and validate the relevant records before treating them as authenticated. ',
      el('a', { href: 'https://www.usenix.org/conference/usenixsecurity25/presentation/zhang-shuhan', text: 'Resolver cache study (USENIX Security 2025)' }),
    ]),
    el('p', { id: 'denial-mode-note' }, [
      el('strong', { text: 'One denial mode at a time. ' }),
      'The in-page signer selects NSEC or NSEC3 for a zone, never both, and the validator rejects a denial response that mixes the two proof families. A ',
      el('a', { href: 'https://arxiv.org/abs/2512.11431', text: 'December 2025 v1 preprint' }),
      ' reports a coexistence ambiguity in a symbolic model. Its idealized NSEC3 secrecy result does not model the offline dictionaries demonstrated here.',
    ]),
    el('p', {}, [
      el('strong', { text: 'Out of scope. ' }),
      'No resolver, no caching, no network, no zone transfers, no DoH/DoT. Algorithms 8, 13 and 15 are implemented; every other real algorithm is reported as unsupported rather than as a forgery. The in-page hierarchy uses ',
      el('code', { text: 'example.' }),
      ' (RFC 2606) and RFC 5737 documentation addresses, and its private keys are published in the repository on purpose — they protect nothing.',
    ]),
  ]);
}

export function mount(root: HTMLElement): void {
  const main = el('main', { id: 'main' });
  // The exhibit strip: the tab list, one numbered cell per exhibit, Challenge last.
  const tablist = el('div', {
    class: 'exhibit-strip',
    role: 'tablist',
    'aria-label': 'DNSSEC exhibits',
  });
  const panels: HTMLElement[] = [];
  const rendered = new Set<string>();

  const activate = (index: number, focus = false): void => {
    TABS.forEach((tab, i) => {
      const button = tablist.children[i] as HTMLButtonElement | undefined;
      const panel = panels[i];
      if (!button || !panel) return;
      const selected = i === index;
      button.setAttribute('aria-selected', selected ? 'true' : 'false');
      button.tabIndex = selected ? 0 : -1;
      panel.hidden = !selected;
      if (selected && !rendered.has(tab.id)) {
        rendered.add(tab.id);
        void tab.render(panel);
      }
      if (selected && focus) button.focus();
    });
  };

  /** A tab opened by hand. The address names the Challenge only while its tab is open. */
  const choose = (index: number, focus = false): void => {
    activate(index, focus);
    if ((index === CHALLENGE) !== isChallengeLink(location.hash)) setHash(index === CHALLENGE ? '#challenge' : '');
  };

  /** Opens the Challenge when the address asks for it. */
  const followLink = (): boolean => {
    if (!isChallengeLink(location.hash)) return false;
    if (!location.hash.startsWith('#share=')) setHash('#challenge');
    activate(CHALLENGE);
    document.getElementById('challenge')?.scrollIntoView({ block: 'start' });
    return true;
  };

  TABS.forEach((tab, index) => {
    const button = el('button', {
      type: 'button',
      class: 'tab-btn exhibit-strip-item',
      role: 'tab',
      id: `tab-${tab.id}`,
      'aria-controls': `panel-${tab.id}`,
      'aria-selected': index === 0 ? 'true' : 'false',
      tabindex: index === 0 ? '0' : '-1',
    }, [
      el('span', { class: 'exhibit-strip-num', 'aria-hidden': 'true', text: String(index + 1).padStart(2, '0') }),
      ` ${tab.label}`,
    ]);
    button.addEventListener('click', () => {
      choose(index);
      // A click also brings the panel's top to just under the sticky top bar (its scroll-margin-top).
      panels[index]?.scrollIntoView({ block: 'start' });
    });
    button.addEventListener('keydown', (event) => {
      const keys: Record<string, number> = {
        ArrowRight: (index + 1) % TABS.length,
        ArrowLeft: (index - 1 + TABS.length) % TABS.length,
        Home: 0,
        End: TABS.length - 1,
      };
      const next = keys[event.key];
      if (next === undefined) return;
      event.preventDefault();
      choose(next, true);
    });
    tablist.append(button);

    const panel = el('section', {
      class: 'panel',
      role: 'tabpanel',
      id: `panel-${tab.id}`,
      'aria-labelledby': `tab-${tab.id}`,
      tabindex: '0',
    });
    panel.hidden = index !== 0;
    panels.push(panel);
  });

  const tabs = el('div', { class: 'tabs' }, [
    el('nav', { 'aria-label': 'Exhibit navigation' }, [tablist]),
    ...panels,
  ]);

  main.append(intro(), tabs, scopeNote());
  // In front of Further reading, Related demos and the footer, which index.html already holds.
  root.prepend(hero(), challengeCallout(), main);
  if (!followLink()) activate(0);
  window.addEventListener('hashchange', () => {
    // The browser looked for the panel before its tab was open, so the keyboard is moved here.
    if (followLink()) panels[CHALLENGE]?.focus({ preventScroll: true });
  });
}
