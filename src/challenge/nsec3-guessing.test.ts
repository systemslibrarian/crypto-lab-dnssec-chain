import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import type { StudentGame, StudentOutcome } from 'crypto-lab-hidden-bit/experiments';
import { beforeAll, describe, expect, it } from 'vitest';

import { CANDIDATES } from '../attack/wordlist.ts';
import { fromHex, toBase32Hex } from '../dns/codec.ts';
import { parseName } from '../dns/name.ts';
import { nsec3Hash } from '../dnssec/nsec3.ts';
import { nsec3WithIterations } from '../zone/demo.ts';
import {
  INFO_LIMIT,
  LISTED_NAMES,
  MAX_ITERATIONS,
  MIN_ITERATIONS,
  RANDOM_LABEL_LENGTH,
  RANDOM_NAMES,
  SALT_BYTES,
  chooseZone,
  createNsec3GuessingChallenge,
  evaluateNames,
  explainNames,
  publishZone,
  readNames,
  type PublishedZone,
  type ZoneChoice,
} from './nsec3-guessing.ts';

const kitFile = (path: string): string =>
  readFileSync(new URL(`../../python/${path}`, import.meta.url), 'utf8');

/** Hashes printed in RFC 5155, and one zone computed with the OpenSSL command line. */
const fixture = JSON.parse(kitFile('fixtures/nsec3-guessing.json')) as {
  rfc5155_salt_hex: string;
  rfc5155_iterations: number;
  rfc5155_hashes: Record<string, string>;
  zone: string;
  listed_labels: string[];
  random_labels: string[];
  salt_hex: string;
  iterations: number;
  hashes: string[];
  right_answer: string;
};
const fixtureChoice: ZoneChoice = {
  labels: [...fixture.listed_labels, ...fixture.random_labels],
  salt: fromHex(fixture.salt_hex),
  iterations: fixture.iterations,
};
const rightNames = fixture.right_answer.split('\n');
const zoneName = 'demo.example.';

interface Info {
  zone: string;
  salt: Uint8Array;
  iterations: number;
  hashes: string[];
  candidates: string[];
}
const info = async (game: StudentGame<string[]>): Promise<Info> =>
  await game.oracles['info']!(null) as unknown as Info;
const bytes = (text: string): Uint8Array => new TextEncoder().encode(text);
const answer = (labels: readonly string[]): Uint8Array =>
  bytes([...labels].sort((a, b) => (a < b ? -1 : 1)).map((label) => `${label}.${zoneName}`).join('\n'));

/** The NSEC3 hash with Node's own SHA-1. It shares no code with the lab on purpose. */
function ownerHash(name: string, salt: Uint8Array, iterations: number): string {
  const wire = name.split('.').map((label) => Buffer.from([label.length, ...Buffer.from(label)]));
  let digest = createHash('sha1').update(Buffer.concat([...wire, salt])).digest();
  for (let round = 0; round < iterations; round += 1) {
    digest = createHash('sha1').update(digest).update(salt).digest();
  }
  // 160 bits are 32 digits in base 32, and toString(32) uses the base32hex alphabet.
  return BigInt(`0x${digest.toString('hex')}`).toString(32).padStart(32, '0');
}

async function play(choose: (given: Info) => readonly string[]): Promise<StudentOutcome> {
  const game = await createNsec3GuessingChallenge();
  const labels = choose(await info(game));
  return game.finish(game.parseResult(answer(labels)));
}

describe('NSEC3 guessing Challenge', () => {
  let published: PublishedZone;
  beforeAll(async () => { published = await publishZone(fixtureChoice); });

  it('pins the numbers of the game and every value that info() gives', async () => {
    expect({ INFO_LIMIT, LISTED_NAMES, RANDOM_NAMES, RANDOM_LABEL_LENGTH, SALT_BYTES, MIN_ITERATIONS, MAX_ITERATIONS })
      .toEqual({
        INFO_LIMIT: 8, LISTED_NAMES: 12, RANDOM_NAMES: 4, RANDOM_LABEL_LENGTH: 12, SALT_BYTES: 8, MIN_ITERATIONS: 1, MAX_ITERATIONS: 10,
      });
    const given = await info(await createNsec3GuessingChallenge({ choice: fixtureChoice }));
    expect(given).toEqual({
      zone: zoneName,
      salt: fromHex(fixture.salt_hex),
      iterations: fixture.iterations,
      hashes: fixture.hashes,
      candidates: CANDIDATES,
    });
    expect(CANDIDATES).toHaveLength(1329);
    // The random labels are the only part of the zone that nothing public leads to.
    for (const label of fixture.random_labels) expect(JSON.stringify(given)).not.toContain(label);
  });

  it('reproduces the hashes in RFC 5155 and a zone computed with OpenSSL', async () => {
    const examples = Object.entries(fixture.rfc5155_hashes);
    expect(examples).toHaveLength(16);
    const salt = fromHex(fixture.rfc5155_salt_hex);
    const params = nsec3WithIterations(fixture.rfc5155_iterations, fixture.rfc5155_salt_hex);
    for (const [name, hash] of examples) {
      expect(toBase32Hex(nsec3Hash(parseName(name), params)).toLowerCase(), name).toBe(hash);
      expect(ownerHash(name, salt, fixture.rfc5155_iterations), name).toBe(hash);
    }

    expect(published.hashes).toEqual(fixture.hashes);
    const game = await createNsec3GuessingChallenge({ choice: fixtureChoice });
    const outcome = await game.finish(game.parseResult(bytes(fixture.right_answer)));
    expect(outcome).toMatchObject({ won: true, title: 'All guessable names recovered' });
  });

  it('is won by comparing hashes in fresh games and never by unchecked candidates', async () => {
    for (let trial = 0; trial < 3; trial += 1) {
      const outcome = await play(({ zone, salt, iterations, hashes, candidates }) =>
        candidates.filter((label) => hashes.includes(ownerHash(`${label}.${zone}`, salt, iterations))));
      expect(outcome).toMatchObject({ won: true, title: 'All guessable names recovered' });
      expect(outcome.detail).toContain('Recovery rate: 12 of 16 names (75%)');

      const unchecked = await play(({ candidates }) => candidates.slice(0, LISTED_NAMES));
      expect(unchecked).toMatchObject({ won: false, title: 'Some names are not in the zone' });

      // Leaving out one part of the hash means that no candidate matches.
      const noSalt = await play(({ zone, iterations, hashes, candidates }) =>
        candidates.filter((label) => hashes.includes(ownerHash(`${label}.${zone}`, new Uint8Array(), iterations))));
      expect(noSalt).toMatchObject({ won: false, title: 'No names returned' });
      const oneRound = await play(({ zone, salt, hashes, candidates }) =>
        candidates.filter((label) => hashes.includes(ownerHash(`${label}.${zone}`, salt, 0))));
      expect(oneRound).toMatchObject({ won: false, title: 'No names returned' });
    }
  });

  it('chooses new names, a new salt and new iterations for every game', async () => {
    const choices = Array.from({ length: 400 }, () => chooseZone());
    const listed = new Set<string>();
    const characters = new Set<string>();
    const iterations = new Set<number>();
    for (const choice of choices) {
      const onList = choice.labels.filter((label) => CANDIDATES.includes(label));
      const random = choice.labels.filter((label) => !CANDIDATES.includes(label));
      expect([onList.length, random.length, new Set(choice.labels).size]).toEqual([12, 4, 16]);
      for (const label of random) expect(label).toMatch(/^[a-z0-9]{12}$/);
      expect(choice.salt).toHaveLength(8);
      onList.forEach((label) => listed.add(label));
      random.forEach((label) => [...label].forEach((character) => characters.add(character)));
      iterations.add(choice.iterations);
    }
    // 4,800 labels from a list of 1,329: about 1,293 different ones are expected.
    expect(listed.size).toBeGreaterThan(1000);
    expect(characters.size).toBe(36);
    expect([...iterations].sort((a, b) => a - b)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    expect(new Set(choices.map(({ salt }) => salt.join())).size).toBe(400);
    expect(new Set(choices.map(({ labels }) => labels.slice(LISTED_NAMES).join())).size).toBe(400);

    const [first, second] = [await info(await createNsec3GuessingChallenge()), await info(await createNsec3GuessingChallenge())];
    for (const given of [first, second]) {
      expect(new Set(given.hashes).size).toBe(17);
      expect(given.hashes).toContain(ownerHash(zoneName, given.salt, given.iterations));
    }
    expect(first.salt).not.toEqual(second.salt);
    expect(first.hashes.some((hash) => second.hashes.includes(hash))).toBe(false);
  });

  it('needs names from the zone, names from the list and no missing name, each on its own', () => {
    const conditions = (names: readonly string[]): unknown => {
      const { allInZone, allOnList, noneMissing, won } = evaluateNames(names, published);
      return { allInZone, allOnList, noneMissing, won };
    };
    const all = { allInZone: true, allOnList: true, noneMissing: true, won: true };
    expect(conditions(rightNames)).toEqual(all);
    // On the list but not in the zone; then in the zone but not on the list.
    expect(conditions([...rightNames, `api.${zoneName}`])).toEqual({ ...all, allInZone: false, won: false });
    for (const name of [zoneName, `${fixture.random_labels[0]}.${zoneName}`]) {
      expect(conditions([...rightNames, name])).toEqual({ ...all, allOnList: false, won: false });
    }
    for (const left of rightNames) {
      expect(conditions(rightNames.filter((name) => name !== left))).toEqual({ ...all, noneMissing: false, won: false });
    }
    expect(evaluateNames(rightNames, published).unreachable)
      .toEqual(expect.arrayContaining(fixture.random_labels.map((label) => `${label}.${zoneName}`)));
  });

  it('names the first thing that went wrong in plain words', () => {
    const explain = (names: readonly string[]): string => {
      const { title, detail } = explainNames(evaluateNames(names, published), published);
      return `${title}: ${detail}`;
    };
    expect(explain(rightNames)).toBe('All guessable names recovered: The zone confirmed all 12 names. The other 4 names, such as 9ahekfwxiicf.demo.example., are not on the candidate list, so this attack does not recover them. Recovery rate: 12 of 16 names (75%).');
    expect(explain([])).toBe('No names returned: Your answer is empty, but the candidate list reaches 12 names in this zone. To test your hash function, hash demo.example. itself: the result must be one of the 17 published hashes.');
    expect(explain([`api.${zoneName}`])).toBe('Some names are not in the zone: You returned 1 name. The zone confirmed 0 of them. For example, api.demo.example. is not in the zone: the hash of that name is not one of the 17 published hashes.');
    expect(explain([...rightNames, `api.${zoneName}`])).toContain('You returned 13 names. The zone confirmed 12 of them. For example, api.demo.example. is not in the zone');
    expect(explain([zoneName, ...rightNames])).toBe('A name is not from the candidate list: demo.example. is in the zone, but it is not a candidate with the zone name added. Return only names that you recovered with the candidate list.');
    expect(explain(rightNames.filter((name) => !name.startsWith('www')))).toBe('Some names are missing: You returned 11 names. The zone confirmed 11 of them, but the candidate list reaches 1 more. For example, www.demo.example. is missing.');
  });

  it('reads an answer strictly and says what to change in it', () => {
    const read = (text: string): string[] => readNames(bytes(text));
    expect(read(fixture.right_answer)).toEqual(rightNames);
    expect(read('')).toEqual([]);
    expect(read(`${zoneName}\nwww.${zoneName}`)).toEqual([zoneName, `www.${zoneName}`]);

    expect(() => readNames(fixture.right_answer)).toThrow(/returned text \(str\).*encode\("ascii"\)/);
    for (const wrong of [null, undefined, 7, rightNames, { names: rightNames }]) {
      expect(() => readNames(wrong)).toThrow(/must return bytes\. Join the full names/);
    }
    expect(() => read(`www.${zoneName}\n`)).toThrow(/Line 2 of your answer is blank/);
    for (const wrong of [
      'www', 'www.demo.example', `WWW.${zoneName}`, ` www.${zoneName}`, `www.${zoneName}\r`, `www..${zoneName}`,
      '.', `w\u00ebb.${zoneName}`, `\\119ww.${zoneName}`, `\ufeffwww.${zoneName}`, `www.${zoneName},mail.${zoneName}`,
    ]) {
      expect(() => read(wrong), wrong).toThrow(/Line 1 of your answer is ".*Each line must be one full name in lowercase/);
    }
    expect(() => read(`${'a'.repeat(64)}.${zoneName}`)).toThrow(/63-octet limit/);
    expect(() => read(`${`${'a'.repeat(60)}.`.repeat(4)}${zoneName}`)).toThrow(/255-octet limit/);
    expect(() => read(`a.${zoneName}\nb.${zoneName}\na.${zoneName}`)).toThrow('Your answer has a.demo.example. more than once.');
    expect(() => read(`www.${zoneName}\nmail.${zoneName}`)).toThrow('mail.demo.example. must come before www.demo.example.');
    // Text order puts "us-east." first, because "-" sorts before ".". DNS order compares whole labels.
    expect(read(`us.${zoneName}\nus-east.${zoneName}`)).toHaveLength(2);
    expect(() => read(`us-east.${zoneName}\nus.${zoneName}`)).toThrow('us.demo.example. must come before us-east.demo.example.');
  });

  it('stops the game on an argument to info(), too many calls or a second answer', async () => {
    const game = await createNsec3GuessingChallenge({ choice: fixtureChoice });
    await expect(game.oracles['info']!('www')).rejects.toThrow(/nothing between the parentheses/);
    await expect(game.oracles['info']!(null)).rejects.toThrow(/ended/);

    const busy = await createNsec3GuessingChallenge({ choice: fixtureChoice });
    for (let call = 0; call < 8; call += 1) await busy.oracles['info']!([]);
    await expect(busy.oracles['info']!([])).rejects.toThrow(/at most 8 calls/);

    const finished = await createNsec3GuessingChallenge({ choice: fixtureChoice });
    await finished.finish([]);
    await expect(finished.finish(rightNames)).rejects.toThrow(/ended/);
  });

  it('records what was returned, wrong, missing and out of reach', async () => {
    const game = await createNsec3GuessingChallenge({ choice: fixtureChoice });
    const returned = [zoneName, `api.${zoneName}`, ...rightNames.slice(1)];
    const { record } = await game.finish(returned);
    expect(record).toEqual({
      exercise: 'nsec3-guessing',
      zone: zoneName,
      salt: fixture.salt_hex,
      extra_iterations: fixture.iterations,
      returned_names: returned,
      not_in_the_zone: [`api.${zoneName}`],
      not_from_the_candidate_list: [zoneName],
      missing_names: [`db.${zoneName}`],
      names_the_list_reaches: expect.arrayContaining(rightNames) as unknown,
      names_the_list_does_not_reach: fixture.random_labels.map((label) => `${label}.${zoneName}`).sort(),
    });
  });

  it('gives the Python kit the same candidate list', () => {
    expect(kitFile('labkit/candidates.txt')).toBe(`${CANDIDATES.join('\n')}\n`);
  });
});
