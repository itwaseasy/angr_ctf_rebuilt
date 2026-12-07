"""Level 10 (10_angr_simprocedures) generator.

The same check_equals_<secret> comparison as in 08 and 09, but the call is the
leaf of the if/else tree from level 02: each of the 2**depth leaves calls check_equals_<secret>(buffer, 16), so there are many call sites.
Returns the 16-char secret and the rendered tree.
"""
from .common import random_string, opaque_if_else_tree

_TREE_DEPTH = 8
_MAGIC = 0xDEADBEEF   # the C sets `x` to this, and the opaque predicates are true only if x == it


def simprocedures(rng):
    secret = random_string(rng, 16)
    leaf = f"equals = check_equals_{secret}(buffer, 16);"
    return {
        "secret": secret,
        "recursive_if_else": opaque_if_else_tree(rng, "x", _MAGIC, _TREE_DEPTH, leaf),
    }
