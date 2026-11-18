"""Level 12_1 (12_1_angr_manual_merge) generator.

Same computed-password scheme as level 12 (see lvl12_veritesting): returns the three
knobs letter0, integer, lamb. Generation is identical to level 12; kept as its own
module so each level owns one. The difference between the levels is in the C
template (level 12 is unrolled; this one is a 32-iteration loop), not here.
"""
import string

# Small primes for per-seed variety; complex_function is well-defined for any.
_LAMBDAS = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71)


def manual_merge(rng):
    return {
        "letter0": rng.choice(string.ascii_uppercase),
        "integer": rng.randint(0, 256),
        "lamb": rng.choice(_LAMBDAS),
    }
