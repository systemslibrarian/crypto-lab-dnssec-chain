"""The NSEC3 guessing game: a small signed zone, and the hashes that it gives to everybody.

Every game makes a new zone called demo.example. with 12 names from a candidate list and 4 names
that start with random characters. The zone publishes the hash of every name, the salt and the number of extra
iterations. Your job is to recover every name that the candidate list reaches.

This file is a separate Python version of the game on the page. It uses only the Python standard
library, and it never asks a real DNS server anything.
"""

import base64
import hashlib
import re
import secrets
import string
from collections import namedtuple
from pathlib import Path

EXERCISES = ("nsec3-guessing",)
INFO_LIMIT = 8
ANSWER_LIMIT = 16_384

ZONE_NAME = "demo.example."
LISTED_NAMES = 12
RANDOM_NAMES = 4
RANDOM_LABEL_LENGTH = 12
SALT_BYTES = 8
MIN_ITERATIONS, MAX_ITERATIONS = 1, 10  # never 0: the extra iterations always matter
CANDIDATES = (Path(__file__).parent / "labkit" / "candidates.txt").read_text(encoding="ascii").split()
FULL_NAME = re.compile(r"(?:[a-z0-9-]{1,63}\.)+")

Zone = namedtuple("Zone", "labels salt iterations")
Result = namedtuple("Result", "won title detail")


def full_name(label):
    return f"{label}.{ZONE_NAME}"


def nsec3_hash(name, salt, iterations):
    """Hash one full name and write the result as the zone publishes it (RFC 5155, section 5)."""
    # In wire form every label has its length in front. The empty part after the last dot
    # becomes the final zero byte.
    wire = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split("."))
    digest = hashlib.sha1(wire + salt).digest()
    for _ in range(iterations):
        digest = hashlib.sha1(digest + salt).digest()
    return base64.b32hexencode(digest).decode("ascii").lower()


def choose_zone():
    """New names, a new salt and a new number of extra iterations."""
    chance = secrets.SystemRandom()
    labels = chance.sample(CANDIDATES, LISTED_NAMES)
    for _ in range(RANDOM_NAMES):
        labels.append("".join(chance.choices(string.ascii_lowercase + string.digits, k=RANDOM_LABEL_LENGTH)))
    return Zone(labels, secrets.token_bytes(SALT_BYTES), chance.randint(MIN_ITERATIONS, MAX_ITERATIONS))


def published_hashes(zone):
    """One hash for every name, the zone's own name included, sorted as in the NSEC3 records."""
    names = [ZONE_NAME, *map(full_name, zone.labels)]
    return sorted(nsec3_hash(name, zone.salt, zone.iterations) for name in names)


def dns_order(name):
    """DNS sorts names by their last label first, then the label before it, and so on."""
    return [label.encode("ascii") for label in reversed(name.split("."))]


def read_names(answer):
    """Read the answer strictly. A mistake in its form stops the game, as on the page."""
    if type(answer) is not bytes:
        raise TypeError('recover(oracle) must return bytes: join the full names with "\\n", then add .encode("ascii")')
    if len(answer) > ANSWER_LIMIT:
        raise ValueError(f"an answer may have at most {ANSWER_LIMIT} bytes, but yours has {len(answer)}")
    if not answer:
        return []
    names = answer.decode("utf-8", errors="replace").split("\n")
    for number, name in enumerate(names, start=1):
        if not name:
            raise ValueError(f'line {number} of your answer is blank: put one "\\n" between two names and none after the last one')
        if not FULL_NAME.fullmatch(name) or len(name) > 254:
            raise ValueError(f"line {number} of your answer is {name[:60]!r}: write one full name in lowercase with a dot at the end")
        if name in names[: number - 1]:
            raise ValueError(f"your answer has {name} more than once")
    for before, after in zip(names, names[1:]):
        if dns_order(before) > dns_order(after):
            raise ValueError(f"{after} must come before {before}: sort the labels first, then add the zone name")
    return names


def judge(names, zone):
    """Check the names against the zone and name the first thing that went wrong."""
    in_zone = {ZONE_NAME, *map(full_name, zone.labels)}
    on_list = set(map(full_name, CANDIDATES))
    reachable = in_zone & on_list

    wrong = [name for name in names if name not in in_zone]
    not_listed = [name for name in names if name not in on_list]
    missing = sorted(reachable - set(names))
    if not names:
        return Result(False, "No names returned", f"to test your hash function, hash {ZONE_NAME} itself: the result must be in hashes")
    if wrong:
        return Result(False, "Some names are not in the zone", f"the zone confirmed {len(names) - len(wrong)} of {len(names)}; it has no name {wrong[0]}")
    if not_listed:
        return Result(False, "A name is not from the candidate list", f"{not_listed[0]} is not a candidate with the zone name added")
    if missing:
        return Result(False, "Some names are missing", f"the candidate list reaches {len(missing)} more, for example {missing[0]}")
    left = sorted(in_zone - on_list - {ZONE_NAME})
    return Result(True, "All guessable names recovered", f"{len(names)} of {len(zone.labels)} names; the other {len(left)}, such as {left[0]}, are not on the candidate list")


class Game:
    """One fresh game. Your program receives its info() method, as `oracle.info()`."""

    def __init__(self, exercise, zone=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._zone = zone or choose_zone()
        self._hashes = published_hashes(self._zone)
        self._calls = 0
        self._ended = False

    def _check_open(self):
        if self._ended:
            raise RuntimeError("this game has ended: start a fresh game")

    def info(self, *arguments):
        """The public facts: the zone's name, the salt, the extra iterations, the hashes and the candidate list."""
        self._check_open()
        self._calls += 1
        if self._calls > INFO_LIMIT:
            self._ended = True
            raise RuntimeError(f"this game allows at most {INFO_LIMIT} calls to info()")
        # As on the page, None and an empty list count as nothing.
        if len(arguments) > 1 or (arguments and arguments[0] not in (None, [], ())):
            self._ended = True
            raise TypeError("call oracle.info() with nothing between the parentheses")
        return {
            "zone": ZONE_NAME,
            "salt": self._zone.salt,
            "iterations": self._zone.iterations,
            "hashes": list(self._hashes),
            "candidates": list(CANDIDATES),
        }

    def finish(self, answer):
        self._check_open()
        self._ended = True
        return judge(read_names(answer), self._zone)


def create_game(exercise):
    return Game(exercise)
