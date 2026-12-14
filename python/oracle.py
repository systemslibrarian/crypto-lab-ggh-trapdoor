"""Home-practice oracle for the GGH mod-six recovery Challenge.

This is an independent Python implementation of the browser contract. It uses
fresh system randomness and mirrors the same small GGH key distribution,
binary-message distribution, plus-or-minus-three error, and public verifier.
"""
from __future__ import annotations

from dataclasses import dataclass
from random import SystemRandom
from typing import Callable

DIMENSION = 8
SIGMA = 3
MODULUS = 2 * SIGMA
L = 4
OPS_PER_ROW = 6
U_CAP = 512


def _identity(n: int) -> list[list[int]]:
    return [[1 if row == column else 0 for column in range(n)] for row in range(n)]


def _matmul(left: list[list[int]], right: list[list[int]]) -> list[list[int]]:
    return [
        [sum(left[row][inner] * right[inner][column] for inner in range(len(right)))
         for column in range(len(right[0]))]
        for row in range(len(left))
    ]


def _vec_mat(vector: list[int], matrix: list[list[int]]) -> list[int]:
    return [sum(vector[row] * matrix[row][column] for row in range(len(vector)))
            for column in range(len(matrix[0]))]


def _invertible_mod_prime(matrix: list[list[int]], prime: int) -> bool:
    work = [[value % prime for value in row] for row in matrix]
    n = len(work)
    for column in range(n):
        pivot = next((row for row in range(column, n) if work[row][column]), None)
        if pivot is None:
            return False
        work[column], work[pivot] = work[pivot], work[column]
        inverse = pow(work[column][column], -1, prime)
        work[column] = [(value * inverse) % prime for value in work[column]]
        for row in range(n):
            if row == column:
                continue
            factor = work[row][column]
            if factor:
                work[row] = [
                    (left - factor * right) % prime
                    for left, right in zip(work[row], work[column])
                ]
    return True


def _keygen(randint: Callable[[int, int], int], random: Callable[[], float]) -> list[list[int]]:
    n = DIMENSION
    k = int((2 * L * n**0.5) + 0.999999999999) + 4 * L
    for _attempt in range(500):
        private = [
            [(k if row == column else 0) + randint(-L, L) for column in range(n)]
            for row in range(n)
        ]
        if _invertible_mod_prime(private, 2) and _invertible_mod_prime(private, 3):
            break
    else:
        raise RuntimeError("no private basis invertible modulo six after 500 draws")

    transform = _identity(n)
    inverse = _identity(n)
    for _ in range(OPS_PER_ROW * n):
        row = randint(0, n - 1)
        other = randint(0, n - 2)
        if other >= row:
            other += 1
        coefficient = 1 if random() < 0.5 else -1
        candidate_row = [
            transform[row][column] + coefficient * transform[other][column]
            for column in range(n)
        ]
        candidate_column = [
            inverse[current][other] - coefficient * inverse[current][row]
            for current in range(n)
        ]
        if any(abs(value) > U_CAP for value in candidate_row + candidate_column):
            continue
        transform[row] = candidate_row
        for current, value in enumerate(candidate_column):
            inverse[current][other] = value

    for row in range(n):
        if random() < 0.5:
            transform[row] = [-value for value in transform[row]]
            for current in range(n):
                inverse[current][row] *= -1

    permutation = list(range(n))
    for position in range(n - 1, 0, -1):
        other = randint(0, position)
        permutation[position], permutation[other] = permutation[other], permutation[position]
    transform = [transform[index] for index in permutation]
    return _matmul(transform, private)


@dataclass(frozen=True)
class TrialResult:
    won: bool
    in_alphabet: bool
    public_verification: bool
    exact: bool


class Oracle:
    def __init__(self, *, rng: SystemRandom | None = None) -> None:
        source = rng or SystemRandom()
        self._basis = _keygen(source.randint, source.random)
        self._hidden = [source.randint(0, 1) for _ in range(DIMENSION)]
        lattice_point = _vec_mat(self._hidden, self._basis)
        self._error = [SIGMA if source.random() < 0.5 else -SIGMA for _ in range(DIMENSION)]
        self._ciphertext = [left + right for left, right in zip(lattice_point, self._error)]
        self._info_calls = 0

    @classmethod
    def from_fixture(cls, fixture: dict) -> "Oracle":
        oracle = cls.__new__(cls)
        oracle._basis = [list(map(int, row)) for row in fixture["public_basis"]]
        oracle._hidden = list(map(int, fixture["hidden"]))
        oracle._error = list(map(int, fixture["error"]))
        oracle._ciphertext = list(map(int, fixture["ciphertext"]))
        oracle._info_calls = 0
        return oracle

    def info(self) -> dict:
        self._info_calls += 1
        if self._info_calls > 1:
            raise RuntimeError("this game allows at most one public info call")
        return {
            "n": DIMENSION,
            "public_basis": [row[:] for row in self._basis],
            "ciphertext": self._ciphertext[:],
            "sigma": SIGMA,
            "modulus": MODULUS,
            "constant_residue": [SIGMA] * DIMENSION,
            "message_alphabet": [0, 1],
            "result_encoding": (
                "return exactly eight signed one-byte coordinates in two-complement order; "
                "this game samples only 0 and 1"
            ),
        }

    def judge(self, returned: object) -> TrialResult:
        if not isinstance(returned, bytes):
            raise TypeError("recover(oracle) must return bytes")
        if len(returned) != DIMENSION:
            raise ValueError(f"recover(oracle) must return exactly {DIMENSION} bytes")
        answer = [value if value < 128 else value - 256 for value in returned]
        in_alphabet = all(value in (0, 1) for value in answer)
        residual = [
            ciphertext - rebuilt
            for ciphertext, rebuilt in zip(self._ciphertext, _vec_mat(answer, self._basis))
        ]
        public_verification = all(abs(value) == SIGMA for value in residual)
        exact = answer == self._hidden
        return TrialResult(
            won=in_alphabet and public_verification and exact,
            in_alphabet=in_alphabet,
            public_verification=public_verification,
            exact=exact,
        )
