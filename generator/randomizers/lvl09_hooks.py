"""Level 09 (09_angr_hooks) generator.

One 16-char uppercase reference string, the same shape as level 08: the template
memcpy's it into the global `password` and embeds it in the comparison function's
name (check_equals_<secret>).
"""
from .common import random_string


def hooks(rng):
    return {"secret": random_string(rng, 16)}
