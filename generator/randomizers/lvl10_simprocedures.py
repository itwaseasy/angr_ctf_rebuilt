"""Level 10 (10_angr_simprocedures) generator.

Same check_equals_<secret> comparison as 08/09, but the call is the leaf of the
opaque-predicate if/else tree (shared with level 02): every one of the 2**depth
leaves calls check_equals_<secret>(buffer, 16), so there are many call sites.
Returns the 16-char secret and the rendered tree.
"""
from .common import random_string, opaque_if_else_tree

_TREE_DEPTH = 8
_MAGIC = 0xDEADBEEF   # the C sets `x` to this; the opaque predicates are true iff x == it


def simprocedures(rng):
    secret = random_string(rng, 16)
    leaf = f"equals = check_equals_{secret}(buffer, 16);"
    return {
        "secret": secret,
        "recursive_if_else": opaque_if_else_tree(rng, "x", _MAGIC, _TREE_DEPTH, leaf),
    }
