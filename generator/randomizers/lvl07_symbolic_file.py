"""Level 07 (07_angr_symbolic_file) generator.

Two random uppercase strings: `secret` is the 8-char transformed target, and
`filename` is the base name of the file the program reads from (rendered as
"<filename>.txt"). complex_function maps A-Z to A-Z, so the uppercase target can
always be reached.
"""
from .common import random_string


def symbolic_file(rng):
    return {
        "secret": random_string(rng, 8),
        "filename": random_string(rng, 8),
    }
