"""Level 05 (05_angr_symbolic_memory) generator.

Returns the expected transformed output (secret, 32 uppercase chars) and two
random padding sizes. complex_function maps A-Z to A-Z, so an uppercase target
can always be reached. The paddings sit around the global user_input buffer, so
its address changes with the seed.

One change from upstream, on purpose: upstream padded up to 2**26 bytes (a ~64MB
BSS array each). The padding is only there to move the address, and 2**20 moves
it enough without a 64MB array.
"""
from .common import random_string

_PAD_MAX = 2 ** 20


def symbolic_memory(rng):
    return {
        "secret": random_string(rng, 32),
        "padding0": rng.randint(0, _PAD_MAX),
        "padding1": rng.randint(0, _PAD_MAX),
    }
