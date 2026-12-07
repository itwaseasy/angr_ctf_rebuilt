"""Level 04 (04_angr_symbolic_stack) generator.

Two target constants plus two complex_functionN bodies. Each one XORs the input
with 32 random constants, so it comes down to `input ^ K` and can be inverted.
Nothing here depends on the arch: the stack layout differs between the arches,
but that comes from the compiler, not from this C.
"""
_UINT32 = 0xFFFFFFFF


def _xor_chain(rng, n=32):
    return "\n  ".join(f"value ^= {rng.randint(0, _UINT32)};" for _ in range(n))


def symbolic_stack(rng):
    return {
        "target0": rng.randint(0, _UINT32),
        "target1": rng.randint(0, _UINT32),
        "complex_function0": _xor_chain(rng),
        "complex_function1": _xor_chain(rng),
    }
