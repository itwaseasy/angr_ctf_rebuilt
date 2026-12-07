"""Level 03 (03_angr_symbolic_registers) generator.

Each of the three complex_function_N bodies is 16-48 random `input += N;` or
`input ^= N;` statements. Every operation can be inverted, so each body has only
one inverse. Nothing here depends on the arch, the register binding is in the
template.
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
