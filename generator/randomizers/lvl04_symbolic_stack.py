"""Level 04 (04_angr_symbolic_stack) generator.

Two target constants plus two complex_functionN bodies, each XORing the input with
32 random constants (so each reduces to `input ^ K`, invertible). Arch-independent
(the stack layout differs per arch at solve time, not in this C).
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
