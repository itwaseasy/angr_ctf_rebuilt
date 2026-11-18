"""Level 05 (05_angr_symbolic_memory) generator.

Produces the expected transformed output (secret, 32 uppercase chars) plus two
random padding sizes. complex_function maps A-Z -> A-Z, so an uppercase target is
always representable. The paddings bracket the global user_input buffer so its
address shifts per seed.

Deviation from upstream kept intentional: upstream padded up to 2**26 bytes (a
~64MB BSS array each). That is just to move the address; 2**20 moves it plenty
without a giant runtime allocation.
"""
from .common import random_string

_PAD_MAX = 2 ** 20


def symbolic_memory(rng):
    return {
        "secret": random_string(rng, 32),
        "padding0": rng.randint(0, _PAD_MAX),
        "padding1": rng.randint(0, _PAD_MAX),
    }
