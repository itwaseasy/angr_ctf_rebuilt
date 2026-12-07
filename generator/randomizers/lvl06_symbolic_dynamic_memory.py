"""Level 06 (06_angr_symbolic_dynamic_memory) generator.

Two expected transformed outputs (secret0, secret1), each 8 uppercase letters,
plus one random padding size. complex_function maps A-Z to A-Z, so uppercase
targets can always be reached. The buffers are malloc'd and their pointers are in
globals. The padding moves those globals, so their addresses change with the seed.

One change from upstream, on purpose: upstream padded up to 2**26 bytes (a ~64MB
BSS array). The padding is only there to move the pointer globals, and 2**20
moves them enough without a 64MB array.
"""
from .common import random_string

_PAD_MAX = 2 ** 20


def symbolic_dynamic_memory(rng):
    return {
        "secret0": random_string(rng, 8),
        "secret1": random_string(rng, 8),
        "padding0": rng.randint(0, _PAD_MAX),
    }
