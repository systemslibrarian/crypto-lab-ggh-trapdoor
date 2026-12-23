# Worked solution: recover a GGH message from the error's constant residue.
#
# GGH encrypts c = m*B + e, and every error entry e[j] is +3 or -3. Modulo 6,
# +3 and -3 are the same number (-3 = 3 - 6), so modulo 6 the error is the
# known constant (3, ..., 3) in every ciphertext. That removes the unknown:
#
#     m*B = c - e = c + (3, ..., 3)   (mod 6)      because -3 = +3 (mod 6)
#
# 6 is not a prime, so dividing by a pivot is not always possible modulo 6.
# We solve the system modulo 2 and modulo 3 instead (there every nonzero number
# has an inverse) and join the two answers with the Chinese remainder theorem.


def solve_mod_prime(basis, rhs, prime):
    """Solve x*B = rhs modulo a prime by Gauss-Jordan elimination.

    The rows of B are the basis vectors, so x*B = rhs is the column system
    B^T x = rhs. The game's key generator only makes bases that can be inverted
    modulo 2 and modulo 3, so a pivot always exists and the answer is unique.
    """
    n = len(basis)
    # Row j of this matrix is column j of B, followed by rhs[j].
    matrix = [[basis[i][j] % prime for i in range(n)] + [rhs[j] % prime] for j in range(n)]
    for column in range(n):
        pivot = next(row for row in range(column, n) if matrix[row][column])
        matrix[column], matrix[pivot] = matrix[pivot], matrix[column]
        inverse = pow(matrix[column][column], -1, prime)
        matrix[column] = [(value * inverse) % prime for value in matrix[column]]
        for row in range(n):
            factor = matrix[row][column]
            if row != column and factor:
                matrix[row] = [(a - factor * b) % prime for a, b in zip(matrix[row], matrix[column])]
    return [row[-1] for row in matrix]


def recover(oracle) -> bytes:
    info = oracle.info()
    basis = info["public_basis"]
    modulus = info["modulus"]  # 2 * sigma = 6
    # c + (3, ..., 3) modulo 6: the right-hand side with no unknown error left.
    rhs = [(c + r) % modulus for c, r in zip(info["ciphertext"], info["constant_residue"])]
    mod_two = solve_mod_prime(basis, rhs, 2)
    mod_three = solve_mod_prime(basis, rhs, 3)
    # Chinese remainder theorem: 3*a + 4*b is a modulo 2 and b modulo 3.
    message = [(3 * a + 4 * b) % 6 for a, b in zip(mod_two, mod_three)]
    # Every message coordinate is 0 or 1, so m modulo 6 is m itself.
    return bytes(message)
