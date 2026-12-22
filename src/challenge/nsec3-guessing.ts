/**
 * Challenge game: recover the guessable names of a zone from its NSEC3 denial records.
 *
 * Every game builds and signs a new `demo.example.` with the lab's own zone code. The
 * student receives what an outsider can collect from the denial records (the hashes, the
 * salt and the number of extra iterations) and the lab's candidate list. The answer is
 * judged by the lab's own server function and its own dictionary attack. Nothing here
 * re-implements them, and nothing here asks a real DNS server anything.
 */

import {
  createBudgetedGame,
  hexString,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { collectHashes, runDictionaryToEnd, type DictionaryTarget } from '../attack/dictionary.ts';
import { CANDIDATES } from '../attack/wordlist.ts';
import { compareNames, parseName, presentName } from '../dns/name.ts';
import { RR_TYPE } from '../dns/types.ts';
import { buildDemoZone, nsec3WithIterations, ZONE, zoneNames } from '../zone/demo.ts';
import { queryZone } from '../zone/resolve.ts';
import type { SignedZone } from '../zone/sign.ts';

/** `oracle.info()` is free and always returns the same values within one game. */
export const INFO_LIMIT = 8;
/** Names in every zone that are made from the candidate list. */
export const LISTED_NAMES = 12;
/** Names in every zone that start with random characters, so that the list does not reach them. */
export const RANDOM_NAMES = 4;
/** The same length as the lab's "Unguessable names" zone. */
export const RANDOM_LABEL_LENGTH = 12;
/** RFC 5155 section 12.1.1: "at least 64 bits long and unpredictable". */
export const SALT_BYTES = 8;
/** Never 0, so that a program which ignores the extra iterations finds nothing. */
export const MIN_ITERATIONS = 1;
export const MAX_ITERATIONS = 10;

const LABEL_CHARACTERS = 'abcdefghijklmnopqrstuvwxyz0123456789';
const ZONE_NAME = presentName(ZONE);

/** What one game chooses freshly. */
export interface ZoneChoice {
  /** The first label of every name below the zone's own name. */
  readonly labels: readonly string[];
  readonly salt: Uint8Array;
  readonly iterations: number;
}

/** One signed zone and what its denial records tell everybody. */
export interface PublishedZone {
  readonly zone: SignedZone;
  /** The first label of every NSEC3 record, in the order in which the zone links them. */
  readonly hashes: readonly string[];
  readonly target: DictionaryTarget;
}

export interface GuessingEvaluation {
  /** The zone's own server confirmed every returned name. */
  readonly allInZone: boolean;
  /** Every returned name is a candidate with the zone name added. */
  readonly allOnList: boolean;
  /** No name that the candidate list reaches is missing. */
  readonly noneMissing: boolean;
  readonly won: boolean;
  readonly returned: readonly string[];
  readonly notInZone: readonly string[];
  readonly notOnList: readonly string[];
  readonly missing: readonly string[];
  /** What the lab's own attack recovers from the same records with the same list. */
  readonly reachable: readonly string[];
  /** Names in the zone that the candidate list does not reach. */
  readonly unreachable: readonly string[];
}

/** A uniform random whole number from 0 to `limit - 1`. */
function randomBelow(limit: number): number {
  const word = new Uint32Array(1);
  // The numbers above the last full multiple of `limit` would favour small results.
  const usable = 2 ** 32 - (2 ** 32 % limit);
  do globalThis.crypto.getRandomValues(word); while (word[0]! >= usable);
  return word[0]! % limit;
}

function randomLabel(): string {
  return Array.from(
    { length: RANDOM_LABEL_LENGTH },
    () => LABEL_CHARACTERS[randomBelow(LABEL_CHARACTERS.length)],
  ).join('');
}

/** New names, a new salt and a new number of extra iterations. */
export function chooseZone(): ZoneChoice {
  const labels = new Set<string>();
  while (labels.size < LISTED_NAMES) labels.add(CANDIDATES[randomBelow(CANDIDATES.length)]!);
  while (labels.size < LISTED_NAMES + RANDOM_NAMES) labels.add(randomLabel());
  return {
    labels: [...labels],
    salt: globalThis.crypto.getRandomValues(new Uint8Array(SALT_BYTES)),
    iterations: MIN_ITERATIONS + randomBelow(MAX_ITERATIONS - MIN_ITERATIONS + 1),
  };
}

/** Build and sign the zone, then collect the hashes from its NSEC3 records. */
export async function publishZone(choice: ZoneChoice): Promise<PublishedZone> {
  const params = nsec3WithIterations(choice.iterations, hexString(choice.salt));
  const zone = await buildDemoZone({ labels: choice.labels, denial: { kind: 'nsec3', params } });
  const hashes = zone.denialRecords
    .filter(({ rrset }) => rrset.type === RR_TYPE.NSEC3)
    .map(({ rrset }) => presentName(rrset.name.slice(0, 1)).slice(0, -1));
  return {
    zone,
    hashes,
    target: { hashes: collectHashes(hashes), apex: ZONE, params, truth: zoneNames(zone) },
  };
}

/** Check one answer against the zone and state each win condition separately. */
export function evaluateNames(returned: readonly string[], published: PublishedZone): GuessingEvaluation {
  const attack = runDictionaryToEnd(published.target, CANDIDATES);
  const reachable = attack.recovered.map(({ name }) => name);
  const onList = new Set(CANDIDATES.map((label) => `${label}.${ZONE_NAME}`));

  const notInZone = returned.filter(
    (name) => queryZone(published.zone, parseName(name), RR_TYPE.A).rcode !== 'NOERROR',
  );
  const notOnList = returned.filter((name) => !onList.has(name));
  const missing = reachable.filter((name) => !returned.includes(name));

  const allInZone = notInZone.length === 0;
  const allOnList = notOnList.length === 0;
  const noneMissing = missing.length === 0;
  return {
    allInZone,
    allOnList,
    noneMissing,
    won: allInZone && allOnList && noneMissing,
    returned,
    notInZone,
    notOnList,
    missing,
    reachable,
    unreachable: attack.missed,
  };
}

const names = (count: number): string => `${count} ${count === 1 ? 'name' : 'names'}`;

/** Say what happened in plain words, naming the first condition that failed. */
export function explainNames(
  result: GuessingEvaluation,
  published: PublishedZone,
): { readonly title: string; readonly detail: string } {
  const reached = result.reachable.length;
  const hashCount = published.hashes.length;
  if (result.won) {
    const total = reached + result.unreachable.length;
    return {
      title: 'All guessable names recovered',
      detail: `The zone confirmed all ${names(reached)}. The other ${names(result.unreachable.length)}, such as ${result.unreachable[0]}, are not on the candidate list, so this attack does not recover them. Recovery rate: ${reached} of ${names(total)} (${Math.round((100 * reached) / total)}%).`,
    };
  }
  if (result.returned.length === 0) {
    return {
      title: 'No names returned',
      detail: `Your answer is empty, but the candidate list reaches ${names(reached)} in this zone. To test your hash function, hash ${ZONE_NAME} itself: the result must be one of the ${hashCount} published hashes.`,
    };
  }
  const start = `You returned ${names(result.returned.length)}. The zone confirmed ${result.returned.length - result.notInZone.length}`;
  if (!result.allInZone) {
    return {
      title: 'Some names are not in the zone',
      detail: `${start} of them. For example, ${result.notInZone[0]} is not in the zone: the hash of that name is not one of the ${hashCount} published hashes.`,
    };
  }
  if (!result.allOnList) {
    return {
      title: 'A name is not from the candidate list',
      detail: `${result.notOnList[0]} is in the zone, but it is not a candidate with the zone name added. Return only names that you recovered with the candidate list.`,
    };
  }
  return {
    title: 'Some names are missing',
    detail: `${start} of them, but the candidate list reaches ${result.missing.length} more. For example, ${result.missing[0]} is missing.`,
  };
}

/** Read the answer strictly. A mistake in its form is an error, never a loss or a win. */
export function readNames(raw: unknown): string[] {
  if (typeof raw === 'string') {
    throw new Error('recover(oracle) must return bytes, but it returned text (str). Add .encode("ascii") to turn text into bytes.');
  }
  if (!(raw instanceof Uint8Array)) {
    throw new Error('recover(oracle) must return bytes. Join the full names with "\\n", then add .encode("ascii").');
  }
  if (raw.length === 0) return [];

  const lines = new TextDecoder('utf-8', { ignoreBOM: true }).decode(raw).split('\n');
  lines.forEach((line, index) => {
    if (line === '') {
      throw new Error(`Line ${index + 1} of your answer is blank. Put one line break ("\\n") between two names and none after the last one.`);
    }
    if (!/^(?:[a-z0-9-]+\.)+$/.test(line)) {
      throw new Error(`Line ${index + 1} of your answer is ${JSON.stringify(line.slice(0, 60))}. Each line must be one full name in lowercase with a dot at the end, such as "www.${ZONE_NAME}".`);
    }
  });
  const repeated = lines.find((line, index) => lines.indexOf(line) !== index);
  if (repeated) throw new Error(`Your answer has ${repeated} more than once. Return each name once.`);

  const labels = lines.map(parseName);
  const late = labels.findIndex((name, index) => index > 0 && compareNames(labels[index - 1]!, name) > 0);
  if (late > 0) {
    throw new Error(`Your names are not in order: ${lines[late]} must come before ${lines[late - 1]} in your answer. Sort the labels first, then add the zone name to each one.`);
  }
  return lines;
}

export interface Nsec3GuessingOptions {
  /** A fixed zone for tests. Real games always choose a new one. */
  readonly choice?: ZoneChoice;
}

/** One fresh game for the browser Challenge. */
export async function createNsec3GuessingChallenge(
  options: Nsec3GuessingOptions = {},
): Promise<StudentGame<string[]>> {
  const published = await publishZone(options.choice ?? chooseZone());
  const { iterations, salt } = published.target.params;

  return createBudgetedGame<string[]>({
    budget: 0,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return {
            zone: ZONE_NAME,
            salt: salt.slice(),
            iterations,
            hashes: [...published.hashes],
            candidates: [...CANDIDATES],
          };
        },
      },
    },
    parseResult: readNames,
    judge(answer: string[]): KitJudgement {
      const result = evaluateNames(answer, published);
      return {
        won: result.won,
        ...explainNames(result, published),
        record: {
          exercise: 'nsec3-guessing',
          zone: ZONE_NAME,
          salt: hexString(salt),
          extra_iterations: iterations,
          returned_names: [...result.returned],
          not_in_the_zone: [...result.notInZone],
          not_from_the_candidate_list: [...result.notOnList],
          missing_names: [...result.missing],
          names_the_list_reaches: [...result.reachable],
          names_the_list_does_not_reach: [...result.unreachable],
        },
      };
    },
  });
}
