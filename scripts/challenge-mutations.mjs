/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/nsec3-guessing.ts';
export const testFile = 'src/challenge/nsec3-guessing.test.ts';

const contract = 'pins the numbers of the game and every value that info() gives';
const published = 'reproduces the hashes in RFC 5155 and a zone computed with OpenSSL';
const fresh = 'is won by comparing hashes in fresh games and never by unchecked candidates';
const newZone = 'chooses new names, a new salt and new iterations for every game';
const conditions = 'needs names from the zone, names from the list and no missing name, each on its own';
const explaining = 'names the first thing that went wrong in plain words';
const reading = 'reads an answer strictly and says what to change in it';
const misuse = 'stops the game on an argument to info(), too many calls or a second answer';
const record = 'records what was returned, wrong, missing and out of reach';

export const mutations = [
  // The win conditions, each removed from the win or loosened on its own.
  { name: 'names outside the zone are dropped from the win', owner: conditions,
    before: 'won: allInZone && allOnList && noneMissing,',
    after: 'won: allOnList && noneMissing,' },
  { name: 'the candidate list is dropped from the win', owner: conditions,
    before: 'won: allInZone && allOnList && noneMissing,',
    after: 'won: allInZone && noneMissing,' },
  { name: 'missing names are dropped from the win', owner: conditions,
    before: 'won: allInZone && allOnList && noneMissing,',
    after: 'won: allInZone && allOnList,' },
  { name: 'every name counts as confirmed by the zone', owner: conditions,
    before: "RR_TYPE.A).rcode !== 'NOERROR',",
    after: "RR_TYPE.A).rcode === undefined," },
  { name: 'one wrong name is allowed', owner: conditions,
    before: 'const allInZone = notInZone.length === 0;',
    after: 'const allInZone = notInZone.length <= 1;' },
  { name: 'one name from outside the list is allowed', owner: conditions,
    before: 'const allOnList = notOnList.length === 0;',
    after: 'const allOnList = notOnList.length <= 1;' },
  { name: 'one missing name is allowed', owner: conditions,
    before: 'const noneMissing = missing.length === 0;',
    after: 'const noneMissing = missing.length <= 1;' },
  { name: 'the judge uses only a part of the candidate list', owner: fresh,
    before: 'runDictionaryToEnd(published.target, CANDIDATES)',
    after: 'runDictionaryToEnd(published.target, CANDIDATES.slice(0, 40))' },

  // The numbers of the game.
  { name: 'fewer names from the list', owner: contract,
    before: 'export const LISTED_NAMES = 12;',
    after: 'export const LISTED_NAMES = 11;' },
  { name: 'fewer random names', owner: contract,
    before: 'export const RANDOM_NAMES = 4;',
    after: 'export const RANDOM_NAMES = 3;' },
  { name: 'shorter random names', owner: contract,
    before: 'export const RANDOM_LABEL_LENGTH = 12;',
    after: 'export const RANDOM_LABEL_LENGTH = 2;' },
  { name: 'a shorter salt', owner: contract,
    before: 'export const SALT_BYTES = 8;',
    after: 'export const SALT_BYTES = 4;' },
  { name: 'a game without extra iterations is possible', owner: contract,
    before: 'export const MIN_ITERATIONS = 1;',
    after: 'export const MIN_ITERATIONS = 0;' },
  { name: 'fewer extra iterations than the page says', owner: contract,
    before: 'export const MAX_ITERATIONS = 10;',
    after: 'export const MAX_ITERATIONS = 9;' },
  { name: 'more free calls than the page says', owner: contract,
    before: 'export const INFO_LIMIT = 8;',
    after: 'export const INFO_LIMIT = 9;' },

  // What is new in every game.
  { name: 'every game uses the first names of the list', owner: newZone,
    before: 'labels.add(CANDIDATES[randomBelow(CANDIDATES.length)]!);',
    after: 'labels.add(CANDIDATES[labels.size]!);' },
  { name: 'only the first part of the list is used', owner: newZone,
    before: 'labels.add(CANDIDATES[randomBelow(CANDIDATES.length)]!);',
    after: 'labels.add(CANDIDATES[randomBelow(200)]!);' },
  { name: 'the random names are not random', owner: newZone,
    before: 'labels.add(randomLabel());',
    after: "labels.add(`omhx7ttg06c${labels.size - LISTED_NAMES}`);" },
  { name: 'random names never use digits', owner: newZone,
    before: 'LABEL_CHARACTERS[randomBelow(LABEL_CHARACTERS.length)],',
    after: 'LABEL_CHARACTERS[randomBelow(26)],' },
  { name: 'every game has the same salt', owner: newZone,
    before: 'salt: globalThis.crypto.getRandomValues(new Uint8Array(SALT_BYTES)),',
    after: 'salt: new Uint8Array(SALT_BYTES),' },
  { name: 'the largest number of extra iterations never comes up', owner: newZone,
    before: 'randomBelow(MAX_ITERATIONS - MIN_ITERATIONS + 1),',
    after: 'randomBelow(MAX_ITERATIONS - MIN_ITERATIONS),' },
  { name: 'the smallest number of extra iterations is ignored', owner: newZone,
    before: 'iterations: MIN_ITERATIONS + randomBelow(',
    after: 'iterations: randomBelow(' },

  // What info() tells the program.
  { name: 'info() gives the wrong zone name', owner: contract,
    before: 'zone: ZONE_NAME,\n            salt',
    after: "zone: 'example.',\n            salt" },
  { name: 'info() withholds the salt', owner: contract,
    before: 'salt: salt.slice(),',
    after: 'salt: new Uint8Array(salt.length),' },
  { name: 'info() counts the first round as an extra one', owner: contract,
    before: '            iterations,\n            hashes',
    after: '            iterations: iterations + 1,\n            hashes' },
  { name: 'info() leaves out a hash', owner: contract,
    before: 'hashes: [...published.hashes],',
    after: 'hashes: published.hashes.slice(1),' },
  { name: 'info() gives a shorter candidate list', owner: contract,
    before: 'candidates: [...CANDIDATES],',
    after: 'candidates: CANDIDATES.slice(0, 1000),' },
  { name: 'the names themselves are given away', owner: contract,
    before: 'candidates: [...CANDIDATES],',
    after: 'candidates: [...CANDIDATES],\n            names: [...published.target.truth],' },
  { name: 'the zone is signed with other parameters than info() says', owner: published,
    before: 'nsec3WithIterations(choice.iterations, hexString(choice.salt))',
    after: "nsec3WithIterations(choice.iterations, '')" },

  // Limits and misuse.
  { name: 'the call limit is not enforced', owner: misuse,
    before: 'publicLimit: INFO_LIMIT,',
    after: 'publicLimit: INFO_LIMIT + 1,' },
  { name: 'info() accepts an argument', owner: misuse,
    before: 'if (!empty) throw',
    after: 'if (false && !empty) throw' },

  // A mistake in the form of the answer must be an error, never a loss or a win.
  { name: 'text is quietly turned into bytes', owner: reading,
    before: "if (typeof raw === 'string') {",
    after: "if (typeof raw === 'string') return readNames(new TextEncoder().encode(raw));\n  if (typeof raw === 'string') {" },
  { name: 'a list is read as names', owner: reading,
    before: 'if (!(raw instanceof Uint8Array)) {',
    after: 'if (Array.isArray(raw)) return raw.map(String);\n  if (!(raw instanceof Uint8Array)) {' },
  { name: 'a line break after the last name is accepted', owner: reading,
    before: ".decode(raw).split('\\n');",
    after: ".decode(raw).trimEnd().split('\\n');" },
  { name: 'uppercase names are accepted', owner: reading,
    before: '[a-z0-9-]+\\.)+$/.test(line)',
    after: '[a-z0-9-]+\\.)+$/i.test(line)' },
  { name: 'a name without its last dot is accepted', owner: reading,
    before: '\\.)+$/.test(line)',
    after: '\\.)+$/.test(`${line}.`)' },
  { name: 'a byte order mark is dropped silently', owner: reading,
    before: "new TextDecoder('utf-8', { ignoreBOM: true })",
    after: "new TextDecoder('utf-8')" },
  { name: 'a repeated name is accepted', owner: reading,
    before: 'if (repeated) throw',
    after: 'if (false && repeated) throw' },
  { name: 'any order is accepted', owner: reading,
    before: 'if (late > 0) {',
    after: 'if (late > 1e9) {' },
  { name: 'names are ordered as text and not as DNS names', owner: reading,
    before: 'index > 0 && compareNames(labels[index - 1]!, name) > 0);',
    after: 'index > 0 && name.length > 0 && lines[index - 1]! > lines[index]!);' },

  { name: 'any character is accepted in a name', owner: reading,
    before: '[a-z0-9-]+\\.)+$/.test(line)',
    after: '[^.]+\\.)+$/.test(line)' },
  { name: 'an empty answer is refused and not judged', owner: reading,
    before: 'if (raw.length === 0) return [];',
    after: '' },

  // What the student is told after a loss.
  { name: 'an empty answer is explained like a missing name', owner: explaining,
    before: 'if (result.returned.length === 0) {',
    after: 'if (result.returned.length < 0) {' },
  { name: 'a wrong name is explained like a missing name', owner: explaining,
    before: 'if (!result.allInZone) {',
    after: 'if (false && !result.allInZone) {' },
  { name: 'a name from outside the list is explained like a missing name', owner: explaining,
    before: 'if (!result.allOnList) {',
    after: 'if (false && !result.allOnList) {' },

  // The record of the game.
  { name: 'the record hides the wrong names', owner: record,
    before: 'not_in_the_zone: [...result.notInZone],',
    after: 'not_in_the_zone: [],' },
  { name: 'the record hides the names from outside the list', owner: record,
    before: 'not_from_the_candidate_list: [...result.notOnList],',
    after: 'not_from_the_candidate_list: [],' },
  { name: 'the record hides the missing names', owner: record,
    before: 'missing_names: [...result.missing],',
    after: 'missing_names: [],' },
];
