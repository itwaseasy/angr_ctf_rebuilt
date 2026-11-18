"""Level 02 (02_angr_find_condition) generator.

A secret plus a tree of opaque-predicate if/else branches, all 2**depth leaves
identical. The tree builder is shared with level 10 (common.opaque_if_else_tree);
only the leaf differs -- here a strcmp of buffer against password.
"""
from .common import secret, opaque_if_else_tree

_TREE_DEPTH = 8
_MAGIC = 0xDEADBEEF   # the C sets `x` to this; the predicates are true iff x == it

_LEAF = ('if (strcmp(buffer, password)) { printf("Try again.\\n"); } '
         'else { printf("Good Job.\\n"); }')


def find_condition(rng):
    data = secret(rng)
    data["recursive_if_else"] = opaque_if_else_tree(rng, "x", _MAGIC, _TREE_DEPTH, _LEAF)
    return data
