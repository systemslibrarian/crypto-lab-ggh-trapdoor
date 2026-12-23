# GGH Trapdoor Python kit

Run only your own or trusted Python files. The native runner executes the selected file in a
separate Python process with your local account’s permissions, including access to files and the
network available to that account. The separate process is not a sandbox: it does not protect your
computer from the program.

The same game as the Challenge on the page, on your own computer. You need
Python 3.10 or newer and nothing else.

## Start here

Write your attack in `starters/recover.py`, then run it:

```sh
python3 run_game.py starters/recover.py
python3 run_game.py starters/recover.py --trials 20
```

`solutions/mod6_recovery.py` is a worked solution. Read it after you try.

## The game

Each game makes a fresh 60-dimensional GGH key, a fresh message `m` of 60
coordinates (each 0 or 1) and a fresh error `e` (each entry +3 or -3). The
ciphertext is `c = m*B + e`, where the rows of the public basis `B` are the
basis vectors.

Your program is `def recover(oracle) -> bytes:`. It may call `oracle.info()`
once, with no argument. `info()` returns a dict of public values:

| key | value |
| --- | --- |
| `n` | 60, the dimension |
| `public_basis` | 60 rows of 60 integers; row i is basis vector i |
| `ciphertext` | 60 integers |
| `sigma` | 3: every error entry is +3 or -3 |
| `modulus` | 6, that is 2 * sigma |
| `constant_residue` | 60 times 3 |
| `message_alphabet` | `[0, 1]` |
| `result_encoding` | a reminder of the answer format |

It never returns the private basis, the error or the message. There is no
other oracle.

Return exactly 60 bytes: byte i is message coordinate i, and every byte is 0
or 1. A list of 60 whole numbers from 0 to 255 is accepted too, as on the page.

## How to win

You win a game when all three hold:

1. every byte of your answer is 0 or 1;
2. your answer equals the encrypted message;
3. it passes the public re-encryption check: `c - answer*B` is +3 or -3 in
   every coordinate.

A random guess wins with probability 2^-60. Trying all 2^60 messages would
take far longer than the time limit. Ordinary lattice reduction also decrypts
keys of this size (the Baseline exhibit on the page); the game counts any exact
recovery, but this exercise asks for the congruence modulo 6, which needs only
linear algebra modulo 2 and modulo 3.

## Rules

As on the page, your program runs in a separate Python process and receives
only an `oracle` with the method `info`. These end the game as an error, never
as a win, and stop the batch, even when your program catches the error: a
second `info()` call, `info()` with an argument, a wrong answer type or length,
an exception, or more than 4 seconds in one game.

## What is in the kit

- `run_game.py`: plays fresh games and counts your wins.
- `oracle.py`: the game. It uses fresh system randomness for every game and
  judges answers with the page's rules and messages.
- `starters/recover.py`: the starting point, with one TODO.
- `solutions/mod6_recovery.py`: the worked solution.
- `fixtures/`: two fixed GGH instances (8 and 60 dimensions) that the page's
  tests and the kit's tests both reproduce.
- `labkit/helpers.py`: the byte helpers that the page also has (`hex`, `xor`,
  `blocks`, `concat`, `equal`, `complement`, `fill`).
- `tests/test_kit.py`: the kit's own tests: `python3 -B -m unittest discover -s tests`.

This kit is a teaching model of a weakness of the original GGH encryption
(1997) on small toy keys. It is not production cryptography and says nothing
about modern lattice schemes such as ML-KEM.
