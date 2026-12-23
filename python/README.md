# GGH Trapdoor Python kit

Run only your own or trusted Python files. The native runner loads the selected file as a Python
module with your local account’s permissions, including access to files and the network available
to that account.

Implement `def recover(oracle) -> bytes:` in `starters/recover.py`, then run:

```sh
python3 run_game.py starters/recover.py --trials 10
```

`oracle.info()` may be called once. It returns the public integer basis, the
ciphertext, `sigma = 3`, modulus `6`, the constant residue vector, and the
binary message alphabet. It never returns the private basis, error, or hidden
message. Return exactly eight bytes whose signed values are the recovered
coordinates in order.

The included solution solves the row equation over the fields modulo two and
three and combines the residues with the Chinese remainder theorem. The runner
uses fresh system randomness for every trial and verifies the candidate both
against the hidden classroom message and by public re-encryption. This kit is a
teaching model of the original GGH error-shape failure, not production
cryptography and not evidence about modern lattice schemes.
