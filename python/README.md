# DNSSEC Chain Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-dnssec-chain/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/nsec3_guessing.py` and read it. It already prints what your program receives,
   and it has three small helper functions.
2. Run it. It returns one name without checking it, so it wins no games yet.

   ```sh
   python3 run_game.py starters/nsec3_guessing.py
   ```

3. Change the program until it wins.

On Windows, type `py` instead of `python3`.

## The exercise

Every game makes a new zone called `demo.example.` with 16 names below it. 12 of them
start with a label from the candidate list, such as `www`. The other 4 start with 12 random
characters. `oracle.info()` gives you what the zone tells everybody, and the candidate list:

| Value | What it is |
| --- | --- |
| `info["zone"]` | the zone's own name, `"demo.example."` |
| `info["salt"]` | 8 random bytes that go into every SHA-1 computation, after the name or after the last result |
| `info["iterations"]` | the number of extra iterations: how many more times SHA-1 is computed, from 1 to 10 |
| `info["hashes"]` | 17 hashes: one for each of the 16 names and one for the zone's own name |
| `info["candidates"]` | the candidate list: 1,329 labels such as `"www"` |

Your program must return `bytes`: the full names that you recovered, one on each line, sorted, each
with a dot at the end. The helper `make_answer(labels, zone)` in the starter does this for you.

You win when three things are true: every name that you return is in the zone, every name comes from
the candidate list, and no name that the list reaches is missing. The list reaches a name when the first
part of that name, such as `www`, is on the list. You may call `oracle.info()` up to
8 times in a game, and you give one answer.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

**A good first test:** hash the zone's own name. The result must be in `info["hashes"]`. If it is not,
check the wire form, the salt and the number of extra iterations.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: a worked answer. Try it yourself first.
- `oracle.py`: the zone, its hashes and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/`: the candidate list, small helper functions and the code that runs your program in its own
  process. You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The zone is invented, and nothing here asks a real DNS server. Test only zones that you are allowed
to test.
