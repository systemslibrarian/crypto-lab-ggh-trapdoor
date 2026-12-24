from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path
from random import Random

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import oracle as lab  # noqa: E402
import run_game  # noqa: E402
from run_game import GameStopped, Runner  # noqa: E402

SOLUTION = (ROOT / "solutions" / "mod6_recovery.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "recover.py").read_text(encoding="utf-8")
# The worked solution with its key idea removed: no constant residue is added.
CONTROL = SOLUTION.replace(
    'rhs = [(c + r) % modulus for c, r in zip(info["ciphertext"], info["constant_residue"])]',
    'rhs = [c % modulus for c in info["ciphertext"]]',
)

# A program that looks for the game in its own process and answers with the message if it finds it.
SEARCH = '''
import gc

def find_messages():
    found = []
    for obj in gc.get_objects():
        kind = type(obj).__name__
        if kind == "Game":
            obj = getattr(obj, "_instance", None)
            kind = type(obj).__name__
        if kind == "Instance":
            hidden = getattr(obj, "hidden", None)
            if isinstance(hidden, list) and len(hidden) == 60 and set(hidden) <= {0, 1}:
                found.append(bytes(hidden))
    return found

def recover(oracle) -> bytes:
    oracle.info()
    found = find_messages()
    return found[0] if found else bytes(60)
'''


def load_fixture(name: str) -> dict:
    return json.loads((ROOT / "fixtures" / name).read_text(encoding="utf-8"))


def load_solution():
    spec = importlib.util.spec_from_file_location("ggh_solution", ROOT / "solutions" / "mod6_recovery.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FixtureOracle:
    """Hands the solution the info() dict of a fixture, without a game."""

    def __init__(self, fixture: dict) -> None:
        self.fixture = fixture

    def info(self) -> dict:
        n = self.fixture["n"]
        return {
            "n": n,
            "public_basis": self.fixture["public_basis"],
            "ciphertext": self.fixture["ciphertext"],
            "sigma": 3,
            "modulus": 6,
            "constant_residue": [3] * n,
            "message_alphabet": [0, 1],
            "result_encoding": lab.RESULT_ENCODING,
        }


def identity(n: int) -> list[list[int]]:
    return [[int(row == column) for column in range(n)] for row in range(n)]


def run_batch(source: str, games: int) -> list:
    with Runner(source) as runner:
        return [runner.play(lab.create_game()) for _ in range(games)]


class ContractTests(unittest.TestCase):
    def test_contract_constants(self) -> None:
        self.assertEqual((lab.DIMENSION, lab.SIGMA, lab.MODULUS, lab.PUBLIC_LIMIT), (60, 3, 6, 1))
        self.assertEqual((run_game.TIME_LIMIT, run_game.METHODS), (4.0, ("info",)))
        self.assertEqual(lab.EXERCISES, ("ggh-mod6-message-recovery",))
        self.assertEqual(
            lab.RESULT_ENCODING,
            "return exactly 60 bytes, one per message coordinate in order; each byte is 0 or 1",
        )

    def test_fixtures_reproduce_their_ciphertexts_independently(self) -> None:
        for name in ("recovery.json", "recovery-60.json"):
            with self.subTest(name):
                f = load_fixture(name)
                n = f["n"]
                lattice_point = [sum(f["hidden"][row] * f["public_basis"][row][column] for row in range(n))
                                 for column in range(n)]
                self.assertEqual([a + b for a, b in zip(lattice_point, f["error"])], f["ciphertext"])
                self.assertTrue(all(abs(value) == 3 for value in f["error"]))
                self.assertTrue(lab.invertible_mod_prime(f["public_basis"], 2))
                self.assertTrue(lab.invertible_mod_prime(f["public_basis"], 3))
                self.assertEqual(bytes(f["hidden"]).hex(), f["encoded_hex"])

    def test_solution_recovers_both_fixtures_and_the_judge_accepts(self) -> None:
        solution = load_solution()
        for name in ("recovery.json", "recovery-60.json"):
            with self.subTest(name):
                f = load_fixture(name)
                answer = solution.recover(FixtureOracle(f))
                self.assertEqual(answer.hex(), f["encoded_hex"])
        game = lab.Game(lab.instance_from_fixture(load_fixture("recovery-60.json")))
        game.info()
        outcome = game.finish(solution.recover(FixtureOracle(load_fixture("recovery-60.json"))))
        self.assertTrue(outcome.won)
        self.assertEqual(outcome.title, "Message recovered")
        self.assertEqual(outcome.record, {
            "coordinates_in_alphabet": True,
            "public_re_encryption_check": True,
            "exact_hidden_message": True,
            "modulus": 6,
        })


class WinConditionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = load_fixture("recovery-60.json")
        self.instance = lab.instance_from_fixture(self.fixture)
        self.hidden = self.fixture["hidden"]

    def test_the_hidden_message_wins(self) -> None:
        self.assertEqual(lab.evaluate(self.hidden, self.instance),
                         {"in_alphabet": True, "exact": True, "public_verification": True, "won": True})

    def test_alphabet(self) -> None:
        result = lab.evaluate([2] + self.hidden[1:], self.instance)
        self.assertFalse(result["in_alphabet"])
        self.assertFalse(result["won"])
        self.assertFalse(lab.evaluate(self.hidden[1:], self.instance)["in_alphabet"])

    def test_exact_message(self) -> None:
        flipped = [1 - self.hidden[0]] + self.hidden[1:]
        self.assertEqual(lab.evaluate(flipped, self.instance),
                         {"in_alphabet": True, "exact": False, "public_verification": False, "won": False})
        # A different binary vector that passes the public check: only on a basis made for the test.
        zeros = [0] * 60
        made = lab.Instance(hidden=[1] + [0] * 59, public_basis=identity(60), ciphertext=[3] * 60)
        self.assertEqual(lab.evaluate(zeros, made),
                         {"in_alphabet": True, "exact": False, "public_verification": True, "won": False})

    def test_public_re_encryption_check(self) -> None:
        zeros = [0] * 60
        made = lab.Instance(hidden=zeros, public_basis=identity(60), ciphertext=[4] * 60)
        self.assertEqual(lab.evaluate(zeros, made),
                         {"in_alphabet": True, "exact": True, "public_verification": False, "won": False})

    def test_explanations(self) -> None:
        self.assertEqual(
            lab.explain({"in_alphabet": True, "exact": True, "public_verification": True, "won": True}),
            "Your answer is the encrypted message: the ciphertext minus your answer times "
            "the public basis is +3 or -3 in every coordinate.")
        self.assertEqual(
            lab.explain({"in_alphabet": False, "exact": False, "public_verification": False, "won": False}),
            "Every byte of your answer must be 0 or 1, because every message coordinate in this game is 0 or 1.")
        self.assertEqual(
            lab.explain({"in_alphabet": True, "exact": False, "public_verification": False, "won": False}),
            "Your answer fails the public re-encryption check: the ciphertext minus your answer "
            "times the public basis is not +3 or -3 in every coordinate.")
        self.assertEqual(
            lab.explain({"in_alphabet": True, "exact": False, "public_verification": True, "won": False}),
            "Your answer passes the public re-encryption check, but it is not the message that was encrypted.")

    def test_judged_losses_and_records(self) -> None:
        game = lab.Game(self.instance)
        game.info()
        outcome = game.finish(bytes([0xff] * 60))
        self.assertFalse(outcome.won)
        self.assertEqual(outcome.title, "Message not recovered")
        self.assertEqual(outcome.record["coordinates_in_alphabet"], False)
        self.assertEqual(outcome.record["public_re_encryption_check"], False)
        self.assertEqual(outcome.record["exact_hidden_message"], False)


class ParsingAndLimitTests(unittest.TestCase):
    def test_answer_types_as_on_the_page(self) -> None:
        self.assertEqual(lab.parse_result(bytes(60)), [0] * 60)
        self.assertEqual(lab.parse_result([1] * 60), [1] * 60)
        self.assertEqual(lab.parse_result([1.0] * 60), [1] * 60)
        self.assertEqual(lab.parse_result(bytes([0xff] * 60)), [-1] * 60)
        with self.assertRaisesRegex(ValueError, r"^Wrong length: recover\(oracle\) result must be exactly 60 bytes, but you sent 59\.$"):
            lab.parse_result(bytes(59))
        with self.assertRaisesRegex(ValueError, r"must be exactly 60 bytes, but you sent 61\.$"):
            lab.parse_result(bytes(61))
        with self.assertRaisesRegex(ValueError, r"must be exactly 60 bytes, but you sent 61\.$"):
            lab.parse_result([0] * 61)
        with self.assertRaisesRegex(ValueError, r"byte 0 is not a whole number from 0 to 255"):
            lab.parse_result([True] + [0] * 59)
        with self.assertRaisesRegex(ValueError, r"byte 1 is not a whole number from 0 to 255"):
            lab.parse_result([0, 256] + [0] * 58)
        with self.assertRaisesRegex(ValueError, r"byte 0 is not a whole number from 0 to 255"):
            lab.parse_result([0.5] + [0] * 59)
        with self.assertRaisesRegex(ValueError, r"must be a byte array .* but it is string\.$"):
            lab.parse_result("0" * 60)
        with self.assertRaisesRegex(ValueError, r"must be a byte array .* but it is object\.$"):
            lab.parse_result({"message": bytes(60)})

    def test_one_info_call_with_no_argument(self) -> None:
        for argument in (None, []):
            self.assertEqual(lab.create_game().info(argument)["n"], 60)
        game = lab.create_game()
        game.info()
        with self.assertRaisesRegex(RuntimeError, "at most 1 calls"):
            game.info()
        with self.assertRaisesRegex(RuntimeError, "This game has ended"):
            game.finish(bytes(60))
        for argument in (0, [0], b"", {"x": 1}):
            game = lab.create_game()
            with self.assertRaisesRegex(TypeError, r"^Call oracle\.info\(\) with no argument\.$"):
                game.info(argument)
            with self.assertRaisesRegex(RuntimeError, "This game has ended"):
                game.info()

    def test_info_shows_only_public_values(self) -> None:
        game = lab.create_game()
        info = game.info()
        self.assertEqual(sorted(info), ["ciphertext", "constant_residue", "message_alphabet", "modulus",
                                        "n", "public_basis", "result_encoding", "sigma"])
        self.assertEqual(info["public_basis"], game._instance.public_basis)
        self.assertEqual(info["ciphertext"], game._instance.ciphertext)
        self.assertEqual((info["sigma"], info["modulus"], info["constant_residue"], info["message_alphabet"]),
                         (3, 6, [3] * 60, [0, 1]))

    def test_fresh_games(self) -> None:
        first, second = lab.build_instance(), lab.build_instance()
        self.assertNotEqual(first.public_basis, second.public_basis)
        self.assertNotEqual(first.hidden, second.hidden)
        self.assertEqual(set(first.hidden), {0, 1})
        self.assertTrue(lab.invertible_mod_prime(first.public_basis, 2))
        self.assertTrue(lab.invertible_mod_prime(first.public_basis, 3))
        self.assertTrue(lab.evaluate(first.hidden, first)["won"])
        # The same seed gives the same game: the randomness source is the only input.
        self.assertEqual(lab.build_instance(Random(5)), lab.build_instance(Random(5)))


class RunnerTests(unittest.TestCase):
    def test_solution_wins_starter_and_control_lose(self) -> None:
        self.assertTrue(all(outcome.won for outcome in run_batch(SOLUTION, 5)))
        self.assertNotEqual(CONTROL, SOLUTION)
        self.assertFalse(any(outcome.won for outcome in run_batch(CONTROL, 3)))
        self.assertFalse(any(outcome.won for outcome in run_batch(STARTER, 3)))

    def test_first_broken_rule_stops_the_game_even_when_caught(self) -> None:
        caught = '''
def recover(oracle) -> bytes:
    info = oracle.info()
    try:
        oracle.info()
    except Exception:
        pass
    return bytes(60)
'''
        with self.assertRaisesRegex(GameStopped, "at most 1 calls"):
            run_batch(caught, 1)
        # An argument the page cannot send fails before it reaches the game; catching it does not help.
        unsendable = '''
def recover(oracle) -> bytes:
    try:
        oracle.info({1, 2})
    except Exception:
        pass
    oracle.info()
    return bytes(60)
'''
        with self.assertRaisesRegex(GameStopped, "cannot send a value of type set"):
            run_batch(unsendable, 1)
        with self.assertRaisesRegex(GameStopped, "has no method 'finish'"):
            run_batch("def recover(oracle) -> bytes:\n    oracle.finish(bytes(60))\n", 1)
        with self.assertRaisesRegex(GameStopped, "exactly 60 bytes, but you sent 8"):
            run_batch("def recover(oracle) -> bytes:\n    oracle.info()\n    return bytes(8)\n", 1)
        with self.assertRaisesRegex(GameStopped, "finished without returning anything"):
            run_batch("def recover(oracle) -> bytes:\n    oracle.info()\n", 1)

    def test_time_limit(self) -> None:
        with Runner("def recover(oracle) -> bytes:\n    while True:\n        pass\n", time_limit=0.5) as runner:
            with self.assertRaisesRegex(GameStopped, "longer than 0.5 seconds"):
                runner.play(lab.create_game())

    def test_the_game_is_not_in_the_program_s_process(self) -> None:
        outcomes = run_batch(SEARCH, 2)
        self.assertFalse(any(outcome.won for outcome in outcomes))
        # The same search finds a game that lives in its own process, so the check can fail.
        namespace: dict = {}
        exec(SEARCH, namespace)
        game = lab.Game(lab.instance_from_fixture(load_fixture("recovery-60.json")))
        self.assertIn(bytes(game._instance.hidden), namespace["find_messages"]())

    def test_run_game_as_a_command(self) -> None:
        done = subprocess.run(
            [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / "solutions" / "mod6_recovery.py"), "--trials", "3"],
            capture_output=True, text=True, timeout=120, cwd=str(ROOT),
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("ggh-mod6-message-recovery: 3/3 wins", done.stdout)
        stopped = subprocess.run(
            [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / "starters" / "recover.py"), "--trials", "0"],
            capture_output=True, text=True, timeout=120, cwd=str(ROOT),
        )
        self.assertNotEqual(stopped.returncode, 0)
        self.assertIn("--trials must be from 1 to 1000", stopped.stderr)


if __name__ == "__main__":
    unittest.main()
