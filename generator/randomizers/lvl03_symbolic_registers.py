"""Level 03 (03_angr_symbolic_registers) generator.

Each of the three complex_function_N bodies is a run of 16-48 random
`input += N;` / `input ^= N;` statements -- every operation invertible, so each
body has a unique inverse. Arch-independent: the register binding lives in the
template, not here.
"""
_UINT32 = 0xFFFFFFFF


def _mangle(rng):
    n = rng.randint(16, 48)
    lines = []
    for _ in range(n):
        op = rng.choice(("+=", "^="))
        lines.append(f"  input {op} {rng.randint(0, _UINT32)};")
    return "\n".join(lines)


def symbolic_registers(rng):
    return {
        "complex_function_1": _mangle(rng),
        "complex_function_2": _mangle(rng),
        "complex_function_3": _mangle(rng),
    }
