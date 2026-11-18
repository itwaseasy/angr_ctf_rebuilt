"""Level 11 (11_angr_sim_scanf) generator.

An 8-char secret (strncpy'd into password[] and run through complex_function by the
template), three padding globals that shift buffer0/buffer1's addresses per seed,
and the opaque if/else tree (shared with 02/10) whose leaf is a scanf("%u %u", ...)
plus a strncmp of each field against a 4-byte half of the transformed secret.
"""
from .common import random_string, opaque_if_else_tree

_PAD_MAX = 2 ** 16
_TREE_DEPTH = 8
_MAGIC = 0xDEADBEEF   # the C sets `x` to this; the opaque predicates are true iff x == it

_LEAF = (
    'scanf("%u %u", (uint32_t*) buffer0, (uint32_t*) buffer1); '
    "keep_going = keep_going "
    "&& !strncmp(buffer0, &password[0], 4) "
    "&& !strncmp(buffer1, &password[4], 4);"
)


def sim_scanf(rng):
    secret = random_string(rng, 8)
    return {
        "secret": secret,
        "secret_len": len(secret),
        "padding0": rng.randint(0, _PAD_MAX),
        "padding1": rng.randint(0, _PAD_MAX),
        "padding2": rng.randint(0, _PAD_MAX),
        "recursive_if_else": opaque_if_else_tree(rng, "x", _MAGIC, _TREE_DEPTH, _LEAF),
    }
