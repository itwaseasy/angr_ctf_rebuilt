"""Level 06 (06_angr_symbolic_dynamic_memory) generator.

Two expected transformed outputs (secret0, secret1), each 8 uppercase letters, plus
one random padding size. complex_function maps A-Z -> A-Z, so uppercase targets are
representable. The buffers are malloc'd and their pointers live in globals; the
padding shifts those pointer globals so their addresses move per seed.

Deviation from upstream kept intentional: upstream padded up to 2**26 bytes (a
~64MB BSS array). That is just to move the pointer-global addresses; 2**20 moves
them plenty without a giant runtime allocation.
"""
from .common import random_string

_PAD_MAX = 2 ** 20


def symbolic_dynamic_memory(rng):
    return {
        "secret0": random_string(rng, 8),
        "secret1": random_string(rng, 8),
        "padding0": rng.randint(0, _PAD_MAX),
    }
