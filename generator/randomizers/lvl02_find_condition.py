"""Level 02 (02_angr_find_condition) generator.

A secret plus a tree of if/else branches with opaque predicates, where all
2**depth leaves are the same. Levels 10 and 11 use the same tree builder
(common.opaque_if_else_tree), only the leaf differs. Here it's a strcmp of buffer
against password.
"""
from .common import secret, opaque_if_else_tree

_TREE_DEPTH = 8
_MAGIC = 0xDEADBEEF   # the C sets `x` to this, and the predicates are true only if x == it

_LEAF = ('if (strcmp(buffer, password)) { printf("Try again.\\n"); } '
         'else { printf("Good Job.\\n"); }')


def find_condition(rng):
    data = secret(rng)
    data["recursive_if_else"] = opaque_if_else_tree(rng, "x", _MAGIC, _TREE_DEPTH, _LEAF)
    return data
