"""Shared seeded generators reused across levels.

A generator takes a seeded random.Random and returns template variables, keeping
generation deterministic per (level, seed). Level-specific generators live in
their own module alongside this one; see the package __init__.
"""
import string

_UINT32 = 0xFFFFFFFF


def opaque_true(rng, variable, value):
    """A C expression that is always true but looks like it depends on `variable`.

    (!(x ^ r ^ (value ^ r))) reduces to !(x ^ value), i.e. true exactly when
    x == value. The C sets x = value, so it always holds — an opaque predicate
    that hides which branch is the real one.
    """
    r = rng.randint(0, _UINT32)
    return f"(!({variable} ^ {r} ^ {value ^ r}))"


def opaque_if_else_tree(rng, variable, value, depth, leaf):
    """Nested if/else where every condition is an opaque-true predicate and all
    2**depth leaves are the same C statement `leaf`.

    Shape follows the original generator: both branches recurse independently (so
    each subtree gets its own random constants and polarity), and the polarity flip
    (`if` vs `if !`) only varies how a node looks. All leaves are identical, which
    is the point (levels 02 and 10 differ only in what `leaf` is).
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

    The shared primitive behind almost every challenge's secret/reference/filename:
    complex_function maps A-Z -> A-Z, so an uppercase target is always reachable.
    """
    return "".join(rng.choice(string.ascii_uppercase) for _ in range(length))


def secret(rng, length=8):
    """Random uppercase string the challenge embeds and checks against, plus its
    length, as template vars {secret, secret_len}.

    Not the literal password the user types — e.g. level 00 transforms the input
    and compares the result to this.
    """
    return {"secret": random_string(rng, length), "secret_len": length}


def expanded_switch(rng, variable, miss, hit, samples):
    """One C `switch (variable)` where exactly one case gets `hit` and the rest
    (and the default) get `miss`.

    Mirrors upstream's generator: pick a target among the samples, emit a case per
    sample (the target gets the hit statement), plus a default miss. The levels
    that use it (15, 16) differ only in the hit/miss statements. `samples` is the
    caller's `rng.sample(...)` so the case values stay part of the level's seed.
    """
    target = rng.choice(samples)
    parts = [f"switch ({variable}) {{"]
    for sample in samples:
        parts.append(f"case {sample}: {hit if sample == target else miss}; break;")
    parts.append(f"default: {miss}; break; }}")
    return " ".join(parts)


def printable_section_address(rng):
    """A 4-byte address whose every byte is an uppercase ASCII letter, so the whole
    address is typeable (the byte order within it doesn't affect that).

    Used by the arbitrary-read/-write levels to pin a `.secret` section (via
    --section-start) to an address the overflow string can spell with printable
    characters.
    """
    addr = 0
    for _ in range(4):
        addr = (addr << 8) | rng.randint(ord("A"), ord("Z"))
    return addr
