"""Level 01 (01_angr_avoid) generator: a secret plus an obfuscated bit-compare tree."""
from .common import secret

# Depth of the comparison tree: this many nested branch levels (~2**13 leaf paths).
_TREE_BITS = 13


def _compare_tree(left, right, random_list, bit):
    """Renders nested C that compares the arrays `left` and `right` one bit at a time.

    It's built the way the original angr_ctf generator did it. At each bit, a
    mismatch sends the path through avoid_me(), and both branches then go on to the
    same comparison of the next lower bit. random_list[0] only picks how the node is
    written (`==` with avoid_me() in the else branch, or `!=` with it in the then
    branch), so you can't spot the failing side by how it looks. The rest of the
    list goes to the next bit ([1:]).
    """
    if bit < 0:
        return f"maybe_good({left}, {right});"

    a = f"CHECK_BIT({left}, {bit})"
    b = f"CHECK_BIT({right}, {bit})"
    rest = _compare_tree(left, right, random_list[1:], bit - 1)

    if random_list[0]:
        return f"if ({a} == {b}) {{ {rest} }} else {{ avoid_me(); {rest} }}"
    else:
        return f"if ({a} != {b}) {{ avoid_me(); {rest} }} else {{ {rest} }}"


def avoid(rng):
    """A secret (common.secret) plus `check_string`, the C from _compare_tree that
    compares the transformed input (buffer) with the secret (password) bit by bit.
    """
    data = secret(rng)
    random_list = [rng.choice((True, False)) for _ in range(_TREE_BITS)]
    data["check_string"] = _compare_tree("buffer", "password", random_list, _TREE_BITS - 1)
    return data
