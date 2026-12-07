"""Level 12 (12_angr_veritesting) generator.

No secret string here: the password is computed, not stored. Returns three
values: a base letter (letter0), an index offset (integer) and the LAMBDA
multiplier (lamb, which changes with the seed, unlike the fixed LAMBDA in the
earlier levels). The template turns them into the target with
complex_function(letter0, i + integer) for each of the 16 input bytes (unrolled).
"""
import string

# LAMBDA is one of these small primes only so that it changes with the seed
# (as upstream did), and complex_function works with any of them.
_LAMBDAS = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71)


def veritesting(rng):
    return {
        "letter0": rng.choice(string.ascii_uppercase),
        "integer": rng.randint(0, 256),
        "lamb": rng.choice(_LAMBDAS),
    }
