def recover(oracle) -> bytes:
    # oracle.info() may be called once. It returns a dict of public values:
    #   n                 60, the dimension
    #   public_basis      60 rows of 60 integers; row i is basis vector i
    #   ciphertext        60 integers: c = m*B + e (m times the basis, plus the error)
    #   sigma, modulus    3 and 6; every error entry is +sigma or -sigma
    #   constant_residue  60 times 3
    #   message_alphabet  [0, 1]: every message coordinate is 0 or 1
    info = oracle.info()
    n = info["n"]
    basis = info["public_basis"]
    ciphertext = info["ciphertext"]
    print("first ciphertext entries:", ciphertext[:5])

    # TODO: find the message m, a list of n numbers, each 0 or 1.
    message = [0] * n

    # The answer: exactly n bytes, byte i is message coordinate i.
    return bytes(message)
