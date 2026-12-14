from __future__ import annotations

import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

import sys
sys.path.insert(0, str(ROOT))

from oracle import DIMENSION, MODULUS, SIGMA, Oracle  # noqa: E402


def _load_solution():
    path = ROOT / "solutions" / "mod6_recovery.py"
    spec = importlib.util.spec_from_file_location("ggh_solution", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class GghKitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.fixture = json.loads((ROOT / "fixtures" / "recovery.json").read_text())
        cls.solution = _load_solution()

    def test_contract_constants(self) -> None:
        self.assertEqual((DIMENSION, SIGMA, MODULUS), (8, 3, 6))

    def test_fixture_reproduces_ciphertext_independently(self) -> None:
        f = self.fixture
        lattice_point = [
            sum(f["hidden"][row] * f["public_basis"][row][column] for row in range(f["n"]))
            for column in range(f["n"])
        ]
        self.assertEqual(
            [left + right for left, right in zip(lattice_point, f["error"])],
            f["ciphertext"],
        )

    def test_known_solution_recovers_the_fixture(self) -> None:
        oracle = Oracle.from_fixture(self.fixture)
        answer = self.solution.recover(oracle)
        self.assertEqual(answer.hex(), self.fixture["encoded_hex"])
        self.assertTrue(oracle.judge(answer).won)

    def test_known_solution_recovers_fresh_games(self) -> None:
        for _ in range(5):
            oracle = Oracle()
            self.assertTrue(oracle.judge(self.solution.recover(oracle)).won)

    def test_wrong_types_lengths_and_public_budget_fail_closed(self) -> None:
        oracle = Oracle.from_fixture(self.fixture)
        with self.assertRaisesRegex(TypeError, "must return bytes"):
            oracle.judge(list(self.fixture["hidden"]))
        with self.assertRaisesRegex(ValueError, "exactly 8 bytes"):
            oracle.judge(bytes(7))
        oracle.info()
        with self.assertRaisesRegex(RuntimeError, "at most one"):
            oracle.info()

    def test_out_of_alphabet_control_is_rejected(self) -> None:
        oracle = Oracle.from_fixture(self.fixture)
        result = oracle.judge(bytes([255] * DIMENSION))
        self.assertFalse(result.won)
        self.assertFalse(result.in_alphabet)
        self.assertFalse(result.public_verification)


if __name__ == "__main__":
    unittest.main()
