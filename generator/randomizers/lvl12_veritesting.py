"""Level 12 (12_angr_veritesting) generator.

No secret string here: the password is computed, not stored. Returns three knobs --
a base letter (letter0), an index offset (integer), and the LAMBDA multiplier (lamb,
randomized per seed, unlike the fixed LAMBDA in earlier levels). The template's
per-position check complex_function(letter0, i + integer), unrolled over the 16
input bytes, turns these into the target.
"""
import string

# LAMBDA is drawn from small primes purely for per-seed variety (as upstream did);
# complex_function stays well-defined for any of them.
_LAMBDAS = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71)


def veritesting(rng):
    return {
        "letter0": rng.choice(string.ascii_uppercase),
        "integer": rng.randint(0, 256),
        "lamb": rng.choice(_LAMBDAS),
    }
