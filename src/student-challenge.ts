/**
 * The Challenge panel: the student writes the NSEC3 guessing attack in Python and measures it.
 *
 * The rules of the game are in `challenge/nsec3-guessing.ts`. This file holds the words around
 * them. Numbers in the text come from the game's own constants, so the two cannot disagree.
 */

import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import solution from '../python/solutions/nsec3_guessing.py?raw';
import starter from '../python/starters/nsec3_guessing.py?raw';
import { CANDIDATES } from './attack/wordlist.ts';
import {
  INFO_LIMIT,
  LISTED_NAMES,
  MAX_ITERATIONS,
  MIN_ITERATIONS,
  RANDOM_LABEL_LENGTH,
  RANDOM_NAMES,
  SALT_BYTES,
  createNsec3GuessingChallenge,
} from './challenge/nsec3-guessing.ts';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return ""; }';

const NAMES = LISTED_NAMES + RANDOM_NAMES;
const HASHES = NAMES + 1; // the zone's own name has a hash too
const LIST_SIZE = CANDIDATES.length.toLocaleString('en-US');

const API =
  `def recover(oracle) -> bytes. Call oracle.info() with nothing between the parentheses. It returns a dictionary with "zone" (the zone’s own name), "salt" (${SALT_BYTES} bytes), "iterations" (the number of extra iterations), "hashes" (a list of ${HASHES} hashes as text) and "candidates" (the candidate list).`;

export const nsec3Guessing: StudentExercise<string[]> = {
  id: 'nsec3-guessing',
  label: 'Recover zone names from hashes',
  description:
    'A zone is a group of DNS names that are managed together. With NSEC3, a zone proves that a name does not exist by showing hashes of its real names, not the names themselves. A hash is a value that is computed from a name. There is no known practical way to compute the name back from it.',
  inputHint:
    'Return bytes: one full name on each line, in lowercase and sorted. Each name ends with a dot, as in "www.demo.example.". The helper make_answer in the starter writes this form for you.',
  apiHint: API,
  metric: {
    kind: 'recovery',
    explanation:
      'Success is the share of fresh games you won. A game counts as won only when your program returns every name that the candidate list reaches and no other name. The result is about this lab’s invented zone and this candidate list. Another zone or another list can give a different result.',
  },
  card: {
    construction:
      `To hash a name, the zone writes it in DNS wire form (the function wire_name in the starter does this), puts the salt (${SALT_BYTES} random bytes) after it and computes SHA-1. For every extra iteration, it puts the salt after the last result and computes SHA-1 again. The signed NSEC3 records show everybody the final hashes, the salt and the number of extra iterations.`,
    game:
      `Every zone has ${NAMES} names below its own name. A label is one part of a name, such as www in “www.demo.example.”. The first label of ${LISTED_NAMES} names comes from the candidate list. The first label of the other ${RANDOM_NAMES} names is ${RANDOM_LABEL_LENGTH} random characters. The candidate list has ${LIST_SIZE} short or common labels, such as www and mail. You receive ${HASHES} hashes, because the zone’s own name has a hash too. Return every name that the candidate list reaches, and no other name.`,
    budget: `Reading these values is free, and you may do it up to ${INFO_LIMIT} times. You get one answer per game. You do not need to ask the zone anything else.`,
    predict:
      `Before you run anything, decide how many of the ${NAMES} names your program can recover, and whether the number of extra iterations makes a difference.`,
    notes: [
      `A good first test: hash the zone’s own name. The result must be one of the ${HASHES} hashes.`,
      `Every game uses from ${MIN_ITERATIONS} to ${MAX_ITERATIONS} extra iterations, so that your program has to handle them. Real zones are advised to use no extra iterations and no salt (RFC 9276, section 3.1).`,
    ],
    links: [
      { href: 'https://doi.org/10.17487/RFC5155', label: 'RFC 5155, section 5: how a name is hashed, and section 12.1.1: this attack' },
      { href: 'https://doi.org/10.17487/RFC4034', label: 'RFC 4034, section 6.1: the order of the names in your answer' },
    ],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter, apiHint: API },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: solution,
    title: 'Hash every candidate and compare',
    prediction: `Every fresh game is won: 100% success. The program recovers ${LISTED_NAMES} of the ${NAMES} names.`,
    explanation:
      `The zone shows everybody the salt and the number of extra iterations, so anyone can hash a name in the same way. The program hashes every candidate and keeps the labels whose hash the zone published. It never reverses a hash. It only guesses and compares. More iterations make every guess slower, but the program still recovers the same names. The other ${RANDOM_NAMES} names were hashed in exactly the same way, but they are not on the candidate list, so the program does not recover them. The hash did not make the difference. What made the difference is how easy a name is to guess.`,
  },
  createGame: () => createNsec3GuessingChallenge(),
};

export function mountDnssecChainChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [nsec3Guessing],
    kind: 'Recover',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Recover the easy-to-guess names of a zone that shows you only hashes.',
    intro:
      'The “NSEC3 guessing” tab runs this attack for you. Now you write it yourself in Python and measure how often it works. The zone shows everybody a hash of each of its names, the salt and the number of extra iterations. Your program receives these values and the candidate list, and it returns the names that it recovered.',
    rules:
      'Every game makes a new zone with new names, a new salt and a newly chosen number of extra iterations. You win a game when every name you return is in the zone, every name comes from the candidate list, and no name that the list reaches is missing. The list reaches a name when the first part of that name, such as www, is on the list. An exception, a wrong return type or a timeout stops the run as an error. Such a game is never counted as a win.',
    runtimeHint:
      'Every game starts your program again from the beginning, with a new zone. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows what your program received and how the zone judged your answer. Your program never receives the names themselves.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        `Write down how many of the ${NAMES} names you expect to recover.`,
        'Run the starter without changing it. Read the values that it prints and decide which of them the zone keeps secret.',
        'Write a function that hashes one name, and test it with the zone’s own name.',
        'Recover the names. Then press “Step one” several times and compare games with few and with many extra iterations. Does the number of recovered names change?',
        `Look at the result of a game that you won. It shows one of the ${RANDOM_NAMES} names that you did not recover. Explain why a longer salt would not protect the other ${LISTED_NAMES}.`,
      ],
      handIn: 'Hand in your program, the exported results and one or two sentences that answer the last step.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'dnssec-chain-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'dnssec-chain-challenge.json',
    onMount: (mounted) => {
      // The shared panel gives the box with the printed text the same name as the section around
      // it. A screen reader would list two equal regions, so the box gets a name of its own.
      const printed = mounted.querySelector('#student-output');
      printed?.removeAttribute('aria-labelledby');
      printed?.setAttribute('aria-label', 'Printed text');
    },
  });
}
