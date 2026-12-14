def recover(oracle) -> bytes:
    info = oracle.info()
    # TODO: solve the public row congruence modulo info["modulus"].
    return bytes(info["n"])
