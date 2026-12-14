def _solve_row_mod_prime(basis: list[list[int]], rhs: list[int], prime: int) -> list[int]:
    n = len(basis)
    # Solve B^T x^T = rhs^T by Gauss-Jordan elimination over GF(prime).
    matrix = [
        [basis[column][row] % prime for column in range(n)] + [rhs[row] % prime]
        for row in range(n)
    ]
    for column in range(n):
        pivot = next(row for row in range(column, n) if matrix[row][column] % prime)
        matrix[column], matrix[pivot] = matrix[pivot], matrix[column]
        inverse = pow(matrix[column][column], -1, prime)
        matrix[column] = [(value * inverse) % prime for value in matrix[column]]
        for row in range(n):
            if row == column:
                continue
            factor = matrix[row][column] % prime
            if factor:
                matrix[row] = [
                    (left - factor * right) % prime
                    for left, right in zip(matrix[row], matrix[column])
                ]
    return [row[-1] for row in matrix]


def _crt_mod_six(mod_two: int, mod_three: int) -> int:
    return next(value for value in range(6) if value % 2 == mod_two and value % 3 == mod_three)


def recover(oracle) -> bytes:
    info = oracle.info()
    basis = info["public_basis"]
    rhs = [
        (ciphertext + residue) % info["modulus"]
        for ciphertext, residue in zip(info["ciphertext"], info["constant_residue"])
    ]
    mod_two = _solve_row_mod_prime(basis, rhs, 2)
    mod_three = _solve_row_mod_prime(basis, rhs, 3)
    residues = [_crt_mod_six(a, b) for a, b in zip(mod_two, mod_three)]
    if any(value not in info["message_alphabet"] for value in residues):
        raise ValueError("the recovered residue is outside the declared binary alphabet")
    return bytes(residues)
