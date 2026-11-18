"""Level 01 (01_angr_avoid) generator: a secret plus an obfuscated bit-compare tree."""
from .common import secret

# Depth of the comparison tree: this many nested branch levels (~2**13 leaf paths).
_TREE_BITS = 13


def _compare_tree(left, right, random_list, bit):
    """Render nested C comparing arrays `left` and `right` one bit at a time.

    Shape follows the original angr_ctf generator. At each bit a mismatch routes
    the path through avoid_me(); either way both branches recurse into the same
    lower-bit comparison. random_list[0] only picks how the node is phrased — `==`
    with the poison in the else branch, or `!=` with it in the then branch — so the
    failing side can't be spotted by pattern. The tail is consumed via [1:].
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
    """A secret (common.secret) plus `check_string`: the bit-compare tree C emitted
    by _compare_tree, comparing the transformed input (buffer) against the secret
    (password).
    """
    data = secret(rng)
    random_list = [rng.choice((True, False)) for _ in range(_TREE_BITS)]
    data["check_string"] = _compare_tree("buffer", "password", random_list, _TREE_BITS - 1)
    return data
