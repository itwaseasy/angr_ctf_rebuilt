"""Seeded generators shared by several levels.

A generator takes a seeded random.Random and returns template variables, so the
same level and seed always give the same C. The generators of single levels are
in their own modules next to this one (see the package __init__).
"""
import string

_UINT32 = 0xFFFFFFFF


def opaque_true(rng, variable, value):
    """A C expression that is always true but looks like it depends on `variable`.

    (!(x ^ r ^ (value ^ r))) reduces to !(x ^ value), so it's true only when
    x == value. The C sets x = value, so it always holds: an opaque predicate
    that hides which branch is the real one.
    """
    r = rng.randint(0, _UINT32)
    return f"(!({variable} ^ {r} ^ {value ^ r}))"


def opaque_if_else_tree(rng, variable, value, depth, leaf):
    """Nested if/else where every condition is always true (opaque_true) and all
    2**depth leaves are the same C statement `leaf`.

    It's built the way the original generator did it: both branches recurse
    separately (so each subtree gets its own random constants and its own `if` or
    `if !`), and the `if !` only changes how a node looks. All leaves being the same
    is the point (levels 02, 10 and 11 differ only in what `leaf` is).
    """
    if depth == 0:
        return leaf

    cond = opaque_true(rng, variable, value)
    then_branch = opaque_if_else_tree(rng, variable, value, depth - 1, leaf)
    else_branch = opaque_if_else_tree(rng, variable, value, depth - 1, leaf)
    if rng.choice((True, False)):
        return f"if ({cond}) {{ {then_branch} }} else {{ {else_branch} }}"
    else:
        return f"if (!{cond}) {{ {then_branch} }} else {{ {else_branch} }}"


def random_string(rng, length):
    """Random string of `length` uppercase ASCII letters.

    Almost every challenge builds its secret, reference string or filename with it.
    complex_function maps A-Z to A-Z, so an uppercase target is always reachable.
    """
    return "".join(rng.choice(string.ascii_uppercase) for _ in range(length))


def secret(rng, length=8):
    """Random uppercase string the challenge embeds and checks against, plus its
    length, as template vars {secret, secret_len}.

    Not the literal password the user types. For example, level 00 transforms the
    input and compares the result to this.
    """
    return {"secret": random_string(rng, length), "secret_len": length}


def expanded_switch(rng, variable, miss, hit, samples):
    """One C `switch (variable)` where exactly one case gets `hit` and the rest
    (and the default) get `miss`.

    Works like upstream's generator: it picks a target among the samples and emits a
    case for each sample (the target gets `hit`), plus a default that gets `miss`.
    The two levels that use it (15 and 16) differ only in those statements.
    `samples` comes from the caller's `rng.sample(...)`, so the case values depend
    on the level's seed too.
    """
    target = rng.choice(samples)
    parts = [f"switch ({variable}) {{"]
    for sample in samples:
        parts.append(f"case {sample}: {hit if sample == target else miss}; break;")
    parts.append(f"default: {miss}; break; }}")
    return " ".join(parts)


def printable_section_address(rng):
    """A 4-byte address where every byte is an uppercase ASCII letter, so you can
    type the whole address, in any byte order.

    Levels 15-17 use it to pin the `.secret` section (with --section-start) at an
    address the overflow string can spell.
    """
    addr = 0
    for _ in range(4):
        addr = (addr << 8) | rng.randint(ord("A"), ord("Z"))
    return addr
