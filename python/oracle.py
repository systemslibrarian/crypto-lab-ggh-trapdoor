"""The GGH Trapdoor Challenge game, for practice on your own computer.

This is an independent Python version of the page's game
(src/challenge/message-recovery.ts). It makes keys the way the lab's key
generator does, encrypts a fresh message of 0s and 1s with an error of +3 or -3
in every coordinate, and judges an answer with the same rules, limits, titles
and messages as the page. Every game uses fresh system randomness.

Your program never receives a Game object: run_game.py runs it in a separate
Python process and passes only the results of oracle.info().
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from random import SystemRandom

EXERCISES = ("ggh-mod6-message-recovery",)
DIMENSION = 60
SIGMA = 3
MODULUS = 2 * SIGMA
PUBLIC_LIMIT = 1          # calls to oracle.info() in one game
L = 4                     # private basis noise: entries of R - k*I are in -4..4
OPS_PER_ROW = 6           # elementary row operations per row for the unimodular U
U_CAP = 512
RESULT_ENCODING = (
    f"return exactly {DIMENSION} bytes, one per message coordinate in order; each byte is 0 or 1"
)
WHERE = "recover(oracle) result"


def _identity(n: int) -> list[list[int]]:
    return [[1 if row == column else 0 for column in range(n)] for row in range(n)]


def _matmul(left: list[list[int]], right: list[list[int]]) -> list[list[int]]:
    columns = list(zip(*right))
    return [[sum(a * b for a, b in zip(row, column)) for column in columns] for row in left]


def vec_mat(vector: list[int], matrix: list[list[int]]) -> list[int]:
    """Row vector times matrix: the lattice point m*B for the row convention c = m*B + e."""
    return [sum(vector[row] * matrix[row][column] for row in range(len(vector)))
            for column in range(len(matrix[0]))]


def invertible_mod_prime(matrix: list[list[int]], prime: int) -> bool:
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
            factor = work[row][column]
            if row != column and factor:
                work[row] = [(left - factor * right) % prime for left, right in zip(work[row], work[column])]
    return True


def keygen(source: SystemRandom, n: int = DIMENSION) -> list[list[int]]:
    """The public basis B = U*R, made as the lab's gghKeygen makes it (k = ceil(2*l*sqrt(n)) + 4*l)."""
    randint = source.randint
    k = math.ceil(2 * L * math.sqrt(n)) + 4 * L
    for _attempt in range(500):
        private = [[(k if row == column else 0) + randint(-L, L) for column in range(n)] for row in range(n)]
        if invertible_mod_prime(private, 2) and invertible_mod_prime(private, 3):
            break
    else:
        raise RuntimeError("no private basis invertible modulo 6 after 500 draws")

    transform = _identity(n)
    inverse = _identity(n)
    for _ in range(OPS_PER_ROW * n):
        row = randint(0, n - 1)
        other = randint(0, n - 2)
        if other >= row:
            other += 1
        coefficient = 1 if source.random() < 0.5 else -1
        candidate_row = [transform[row][column] + coefficient * transform[other][column] for column in range(n)]
        candidate_column = [inverse[current][other] - coefficient * inverse[current][row] for current in range(n)]
        if any(abs(value) > U_CAP for value in candidate_row + candidate_column):
            continue
        transform[row] = candidate_row
        for current, value in enumerate(candidate_column):
            inverse[current][other] = value
    for row in range(n):
        if source.random() < 0.5:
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
class Instance:
    hidden: list[int]
    public_basis: list[list[int]]
    ciphertext: list[int]


@dataclass(frozen=True)
class Outcome:
    won: bool
    title: str
    detail: str
    record: dict


def build_instance(source: SystemRandom | None = None) -> Instance:
    source = source or SystemRandom()
    basis = keygen(source)
    hidden = [0 if source.random() < 0.5 else 1 for _ in range(DIMENSION)]
    error = [SIGMA if source.random() < 0.5 else -SIGMA for _ in range(DIMENSION)]
    ciphertext = [point + noise for point, noise in zip(vec_mat(hidden, basis), error)]
    return Instance(hidden=hidden, public_basis=basis, ciphertext=ciphertext)


def instance_from_fixture(fixture: dict) -> Instance:
    return Instance(
        hidden=[int(value) for value in fixture["hidden"]],
        public_basis=[[int(value) for value in row] for row in fixture["public_basis"]],
        ciphertext=[int(value) for value in fixture["ciphertext"]],
    )


def _js_typeof(value: object) -> str:
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    return "object"


def parse_result(raw: object) -> list[int]:
    """The page's readBytes(raw, 'recover(oracle) result', {exact: 60}), then signed bytes.

    As on the page, bytes and a list of whole numbers 0..255 are both byte arrays.
    """
    if isinstance(raw, (bytes, bytearray)):
        values = list(raw)
    elif isinstance(raw, list):
        values = []
        for index, item in enumerate(raw):
            whole = (
                not isinstance(item, bool)
                and isinstance(item, (int, float))
                and math.isfinite(item)
                and float(item).is_integer()
                and 0 <= item <= 255
            )
            if not whole:
                raise ValueError(f"{WHERE}: byte {index} is not a whole number from 0 to 255.")
            values.append(int(item))
    else:
        raise ValueError(
            f"{WHERE} must be a byte array (Uint8Array or array of numbers 0–255), but it is {_js_typeof(raw)}."
        )
    if len(values) != DIMENSION:
        raise ValueError(f"Wrong length: {WHERE} must be exactly {DIMENSION} bytes, but you sent {len(values)}.")
    return [value if value < 0x80 else value - 0x100 for value in values]


def evaluate(answer: list[int], instance: Instance) -> dict:
    """Each win condition on its own, as evaluateRecovery on the page."""
    in_alphabet = len(answer) == DIMENSION and all(value in (0, 1) for value in answer)
    exact = answer == instance.hidden
    rebuilt = vec_mat(answer, instance.public_basis) if len(answer) == len(instance.public_basis) else None
    public_verification = rebuilt is not None and all(
        abs(cipher - point) == SIGMA for cipher, point in zip(instance.ciphertext, rebuilt)
    )
    return {
        "in_alphabet": in_alphabet,
        "exact": exact,
        "public_verification": public_verification,
        "won": in_alphabet and exact and public_verification,
    }


def explain(result: dict) -> str:
    if result["won"]:
        return ("Your answer is the encrypted message: the ciphertext minus your answer times "
                "the public basis is +3 or -3 in every coordinate.")
    if not result["in_alphabet"]:
        return "Every byte of your answer must be 0 or 1, because every message coordinate in this game is 0 or 1."
    if not result["public_verification"]:
        return ("Your answer fails the public re-encryption check: the ciphertext minus your answer "
                "times the public basis is not +3 or -3 in every coordinate.")
    return "Your answer passes the public re-encryption check, but it is not the message that was encrypted."


class Game:
    """One game. Its only public method for your program is info(); run_game.py calls finish()."""

    def __init__(self, instance: Instance) -> None:
        self._instance = instance
        self._public_calls = 0
        self._ended = False

    def _check_open(self) -> None:
        if self._ended:
            raise RuntimeError("This game has ended. Start a fresh game.")

    def info(self, argument: object = None) -> dict:
        """The public values of this game. Call it once, with no argument."""
        self._check_open()
        try:
            self._public_calls += 1
            if self._public_calls > PUBLIC_LIMIT:
                raise RuntimeError(f"This game allows at most {PUBLIC_LIMIT} calls to its public helper oracles.")
            if not (argument is None or (isinstance(argument, list) and not argument)):
                raise TypeError("Call oracle.info() with no argument.")
        except Exception:
            self._ended = True
            raise
        return {
            "n": DIMENSION,
            "public_basis": [row[:] for row in self._instance.public_basis],
            "ciphertext": self._instance.ciphertext[:],
            "sigma": SIGMA,
            "modulus": MODULUS,
            "constant_residue": [SIGMA] * DIMENSION,
            "message_alphabet": [0, 1],
            "result_encoding": RESULT_ENCODING,
        }

    def finish(self, raw: object) -> Outcome:
        self._check_open()
        self._ended = True
        answer = parse_result(raw)
        result = evaluate(answer, self._instance)
        return Outcome(
            won=result["won"],
            title="Message recovered" if result["won"] else "Message not recovered",
            detail=explain(result),
            record={
                "coordinates_in_alphabet": result["in_alphabet"],
                "public_re_encryption_check": result["public_verification"],
                "exact_hidden_message": result["exact"],
                "modulus": MODULUS,
            },
        )


def create_game(exercise: str = EXERCISES[0], *, source: SystemRandom | None = None) -> Game:
    if exercise not in EXERCISES:
        raise ValueError(f"unknown exercise {exercise!r}; this kit has {', '.join(EXERCISES)}")
    return Game(build_instance(source))
