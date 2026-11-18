"""Level 08 (08_angr_constraints) generator.

One 16-char uppercase reference string (`secret`). The template memcpy's it into the
global `password` buffer and embeds it in the comparison function's name
(check_equals_<secret>).
"""
from .common import random_string


def constraints(rng):
    return {"secret": random_string(rng, 16)}
