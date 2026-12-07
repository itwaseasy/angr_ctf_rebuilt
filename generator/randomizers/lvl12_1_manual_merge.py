"""Level 12_1 (12_1_angr_manual_merge) generator.

The password is computed the same way as in level 12 (see lvl12_veritesting), and
this returns the same three values: letter0, integer and lamb. The code is the
same as for level 12, it's a separate module so that each level has its own. The
levels differ in the C template (level 12 is unrolled, this one is a 32-iteration
loop), not here.
"""
import string

# Small primes, so that the multiplier changes with the seed. complex_function
# works with any of them.
_LAMBDAS = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71)


def manual_merge(rng):
    return {
        "letter0": rng.choice(string.ascii_uppercase),
        "integer": rng.randint(0, 256),
        "lamb": rng.choice(_LAMBDAS),
    }
