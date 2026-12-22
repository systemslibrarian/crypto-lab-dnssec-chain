"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "nsec3-guessing.json").read_text(encoding="utf-8"))
EXERCISE = "nsec3-guessing"
SOLUTION = ROOT / "solutions" / "nsec3_guessing.py"
STARTER = ROOT / "starters" / "nsec3_guessing.py"
RIGHT = FIXTURE["right_answer"].split("\n")


def fixture_zone():
    return oracle.Zone(FIXTURE["listed_labels"] + FIXTURE["random_labels"], bytes.fromhex(FIXTURE["salt_hex"]), FIXTURE["iterations"])


def fixture_game():
    return oracle.Game(EXERCISE, fixture_zone())


def encode(names):
    return "\n".join(names).encode("ascii")


class HashTests(unittest.TestCase):
    def test_the_hashes_printed_in_rfc_5155_are_reproduced(self):
        salt = bytes.fromhex(FIXTURE["rfc5155_salt_hex"])
        self.assertEqual(len(FIXTURE["rfc5155_hashes"]), 16)
        for name, value in FIXTURE["rfc5155_hashes"].items():
            self.assertEqual(oracle.nsec3_hash(name, salt, FIXTURE["rfc5155_iterations"]), value, name)

    def test_the_zone_computed_with_openssl_is_reproduced_and_solved(self):
        self.assertEqual(oracle.published_hashes(fixture_zone()), FIXTURE["hashes"])
        result = fixture_game().finish(FIXTURE["right_answer"].encode("ascii"))
        self.assertEqual((result.won, result.title), (True, "All guessable names recovered"))
        self.assertEqual(result.detail, "12 of 16 names; the other 4, such as 9ahekfwxiicf.demo.example., are not on the candidate list")


class GameTests(unittest.TestCase):
    def test_each_win_condition_matters_on_its_own(self):
        def title(names):
            result = oracle.judge(names, fixture_zone())
            self.assertEqual(result.won, result.title == "All guessable names recovered")
            return result.title

        hidden = oracle.full_name(FIXTURE["random_labels"][0])
        self.assertEqual(title(RIGHT), "All guessable names recovered")
        self.assertEqual(title([*RIGHT, "api.demo.example."]), "Some names are not in the zone")
        self.assertEqual(title([oracle.ZONE_NAME, *RIGHT]), "A name is not from the candidate list")
        self.assertEqual(title([*RIGHT, hidden]), "A name is not from the candidate list")
        for left in RIGHT:
            self.assertEqual(title([name for name in RIGHT if name != left]), "Some names are missing")
        self.assertEqual(title([]), "No names returned")

    def test_info_gives_public_values_only(self):
        facts = fixture_game().info()
        self.assertEqual(facts, {
            "zone": "demo.example.",
            "salt": bytes.fromhex(FIXTURE["salt_hex"]),
            "iterations": FIXTURE["iterations"],
            "hashes": FIXTURE["hashes"],
            "candidates": oracle.CANDIDATES,
        })
        self.assertEqual((len(oracle.CANDIDATES), len(set(oracle.CANDIDATES))), (1329, 1329))
        for label in FIXTURE["random_labels"]:
            self.assertNotIn(label, repr(facts))

    def test_every_game_has_a_new_zone(self):
        zones = [oracle.choose_zone() for _ in range(300)]
        for labels, salt, _ in zones:
            listed = [label for label in labels if label in oracle.CANDIDATES]
            hidden = [label for label in labels if label not in oracle.CANDIDATES]
            self.assertEqual((len(listed), len(hidden), len(set(labels)), len(salt)), (12, 4, 16, 8))
            for label in hidden:
                self.assertRegex(label, r"\A[a-z0-9]{12}\Z")
        self.assertEqual({zone.iterations for zone in zones}, set(range(1, 11)))
        self.assertEqual(len({zone.salt for zone in zones}), 300)
        self.assertEqual(len({tuple(sorted(zone.labels)) for zone in zones}), 300)
        self.assertGreater(len({label for zone in zones for label in zone.labels[:12]}), 900)
        self.assertNotEqual(oracle.create_game(EXERCISE).info(), oracle.create_game(EXERCISE).info())

    def test_wrong_types_and_wrong_forms_stop_the_game(self):
        for wrong in (None, FIXTURE["right_answer"], RIGHT, 7, bytearray(encode(RIGHT)), tuple(RIGHT)):
            with self.assertRaises(TypeError):
                fixture_game().finish(wrong)
        zone = oracle.ZONE_NAME
        for text, words in (
            (f"www.{zone}\n", "line 2 of your answer is blank"),
            ("www", "line 1 .* one full name in lowercase"),
            ("www.demo.example", "line 1 .* one full name in lowercase"),
            (f"WWW.{zone}", "line 1 .* one full name in lowercase"),
            (f"www.{zone}\r", "line 1 .* one full name in lowercase"),
            (f"w\u00ebb.{zone}", "line 1 .* one full name in lowercase"),
            (f"\ufeffwww.{zone}", "line 1 .* one full name in lowercase"),
            (f"{'a' * 64}.{zone}", "line 1 .* one full name in lowercase"),
            (f"{('a' * 60 + '.') * 4}{zone}", "line 1 .* one full name in lowercase"),
            (f"a.{zone}\nb.{zone}\na.{zone}", "more than once"),
            (f"www.{zone}\nmail.{zone}", f"mail.{zone} must come before www.{zone}"),
            # DNS order compares whole labels, so "us" comes before "us-east".
            (f"us-east.{zone}\nus.{zone}", f"us.{zone} must come before us-east.{zone}"),
        ):
            with self.assertRaisesRegex(ValueError, words, msg=repr(text)):
                fixture_game().finish(text.encode("utf-8"))
        self.assertEqual(oracle.read_names(encode([zone, f"www.{zone}"])), [zone, f"www.{zone}"])

    def test_the_whole_candidate_list_is_too_long_for_one_answer(self):
        everything = encode([oracle.full_name(label) for label in sorted(oracle.CANDIDATES)])
        self.assertEqual(len(everything), 24_456)
        with self.assertRaisesRegex(ValueError, "at most 16384 bytes"):
            fixture_game().finish(everything)

    def test_extra_calls_and_calls_after_the_end_stop_the_game(self):
        game = fixture_game()
        for _ in range(8):
            game.info()
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            game.info()
        with self.assertRaisesRegex(RuntimeError, "has ended"):
            game.finish(encode(RIGHT))
        # As on the page, None and an empty list count as nothing. Everything else is refused.
        for nothing in ((), (None,), ([],)):
            self.assertEqual(fixture_game().info(*nothing), fixture_game().info())
        for something in (("www",), (0,), (False,), (b"",), (None, None)):
            with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
                fixture_game().info(*something)
        finished = fixture_game()
        finished.finish(b"")
        for call in (finished.info, lambda: finished.finish(encode(RIGHT))):
            with self.assertRaisesRegex(RuntimeError, "has ended"):
                call()


class ProgramTests(unittest.TestCase):
    def test_the_solution_wins_fresh_games_and_loses_without_the_hash_check(self):
        start = run_game.load_program(SOLUTION)
        for _ in range(5):
            result = run_game.play(start(), EXERCISE)
            self.assertEqual((result.won, result.title), (True, "All guessable names recovered"))

        text = SOLUTION.read_text(encoding="utf-8")
        check = 'if nsec3_hash(f"{label}.{zone}", salt, iterations) in published:'
        self.assertEqual(text.count(check), 1)
        with tempfile.TemporaryDirectory() as folder:
            control = Path(folder) / "nsec3_guessing.py"
            control.write_text(text.replace(check, "if len(found) < 12:"), encoding="utf-8")
            start = run_game.load_program(control)
            for _ in range(5):
                result = run_game.play(start(), EXERCISE)
                self.assertEqual((result.won, result.title), (False, "Some names are not in the zone"))

    def test_a_program_receives_only_info_and_cannot_hide_a_broken_rule(self):
        def look(game):
            self.assertEqual([name for name in dir(game) if not name.startswith("_")], ["info"])
            return b""

        def hide_the_error(game):
            for _ in range(9):
                try:
                    game.info()
                except RuntimeError:
                    pass
            return b""

        self.assertEqual(run_game.play(look, EXERCISE).title, "No names returned")
        # The page sends a bytearray as bytes, so the command does too.
        self.assertEqual(run_game.play(lambda game: bytearray(game.info()["zone"], "ascii"), EXERCISE).title,
                         "A name is not from the candidate list")
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            run_game.play(hide_the_error, EXERCISE)

    def test_the_command_line_counts_the_wins(self):
        for program, line in ((SOLUTION, f"{EXERCISE}: 2/2 wins"), (STARTER, f"{EXERCISE}: 0/2 wins")):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(program), "--trials", "2"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
