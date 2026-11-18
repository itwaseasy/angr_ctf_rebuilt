"""Per-level build + randomization config: one Level per challenge.

Replaces upstream's 18 near-duplicate generate.py scripts; everything that
differs between levels lives here as data, read by generate.py.
"""
from collections.abc import Callable
from dataclasses import dataclass, field
import random

import randomizers


# Per-level flags mirror upstream's gcc line for that level (its generate.py), so a
# rebuilt binary matches the original. The -m32/-m64 target flag is intentionally
# absent — it comes from the toolchain.
NO_PIE_C = ["-fno-pie"]  # fixed non-PIE load address; EVERY level (the Level default)
NO_PIE_LD = ["-no-pie"]
# Upstream passes -fcf-protection=none on level 00 only (not the rest), so we do too.
# Inert on the pinned toolchain anyway (Debian gcc 14.2.0 defaults cf-protection to
# none), but kept level-00-only to match upstream rather than for an effect.
NO_CET = ["-fcf-protection=none"]
# Keep the stack canary off so the frame layout matches what the solver reconstructs
# (levels 04, 15; upstream passes it there too). Debian gcc enables -fstack-protector
# via spec, so this flag does real work despite -Q --help showing it disabled.
NO_SSP = ["-fno-stack-protector"]
# Static linking (level 13): libc is baked in, so angr can't swap in SimProcedures by
# import -- the whole point of the challenge. A link-time flag.
STATIC = ["-static"]


@dataclass
class Level:
    template: str
    randomize: Callable[[random.Random], dict] = lambda rng: {}
    # Every level is non-PIE, so that is the default; entries list only what they
    # ADD (e.g. NO_CET, NO_SSP) or change.
    cflags: list[str] = field(default_factory=lambda: list(NO_PIE_C))
    ldflags: list[str] = field(default_factory=lambda: list(NO_PIE_LD))
    kind: str = "exe"  # exe | shared (loader + .so)
    # KIND="shared" only: the .so is rendered from this template and is the solve
    # target; `template` above is then the small harness exe that links it (so the
    # cflags/ldflags above apply to the harness). The .so's own build flags (-fpic,
    # -fno-stack-protector, -shared) are invariant for the kind, so they live in the
    # CMake function, not here.
    lib_template: str = ""


LEVELS: dict[str, Level] = {
    "00_angr_find": Level(
        template="00_angr_find.c.jinja",
        randomize=randomizers.secret,
        cflags=NO_PIE_C + NO_CET,
    ),
    "01_angr_avoid": Level(
        template="01_angr_avoid.c.jinja",
        randomize=randomizers.avoid,
    ),
    "02_angr_find_condition": Level(
        template="02_angr_find_condition.c.jinja",
        randomize=randomizers.find_condition,
    ),
    "03_angr_symbolic_registers": Level(
        template="03_angr_symbolic_registers.c.jinja",
        randomize=randomizers.symbolic_registers,
    ),
    "04_angr_symbolic_stack": Level(
        template="04_angr_symbolic_stack.c.jinja",
        randomize=randomizers.symbolic_stack,
        cflags=NO_PIE_C + NO_SSP,
    ),
    "05_angr_symbolic_memory": Level(
        template="05_angr_symbolic_memory.c.jinja",
        randomize=randomizers.symbolic_memory,
    ),
    "06_angr_symbolic_dynamic_memory": Level(
        template="06_angr_symbolic_dynamic_memory.c.jinja",
        randomize=randomizers.symbolic_dynamic_memory,
    ),
    "07_angr_symbolic_file": Level(
        template="07_angr_symbolic_file.c.jinja",
        randomize=randomizers.symbolic_file,
    ),
    "08_angr_constraints": Level(
        template="08_angr_constraints.c.jinja",
        randomize=randomizers.constraints,
    ),
    "09_angr_hooks": Level(
        template="09_angr_hooks.c.jinja",
        randomize=randomizers.hooks,
    ),
    "10_angr_simprocedures": Level(
        template="10_angr_simprocedures.c.jinja",
        randomize=randomizers.simprocedures,
    ),
    "11_angr_sim_scanf": Level(
        template="11_angr_sim_scanf.c.jinja",
        randomize=randomizers.sim_scanf,
    ),
    "12_angr_veritesting": Level(
        template="12_angr_veritesting.c.jinja",
        randomize=randomizers.veritesting,
    ),
    "12_1_angr_manual_merge": Level(
        template="12_1_angr_manual_merge.c.jinja",
        randomize=randomizers.manual_merge,
    ),
    "13_angr_static_binary": Level(
        template="13_angr_static_binary.c.jinja",
        randomize=randomizers.secret,  # just an 8-char secret, like level 00
        ldflags=NO_PIE_LD + STATIC,
    ),
    "14_angr_shared_library": Level(
        # `template` is the harness exe; `lib_template` is the .so angr solves.
        template="14_angr_shared_library.c.jinja",
        lib_template="14_angr_shared_library_so.c.jinja",
        randomize=randomizers.secret,  # 8-char secret lives in the .so, like level 00
        kind="shared",
    ),
    "15_angr_arbitrary_read": Level(
        template="15_angr_arbitrary_read.c.jinja",
        randomize=randomizers.arbitrary_read,
        # Overflow must reach to_print, so no stack canary (upstream passes it too).
        # The seed-derived --section-start ldflag is appended by generate.py from
        # the randomizer's `_ldflags`.
        cflags=NO_PIE_C + NO_SSP,
    ),
    "16_angr_arbitrary_write": Level(
        template="16_angr_arbitrary_write.c.jinja",
        randomize=randomizers.arbitrary_write,
        # Same shape as 15: overflow reaches to_copy_to, so no stack canary, and the
        # seed-derived --section-start ldflag (pinning password_buffer) is appended
        # by generate.py from the randomizer's `_ldflags`.
        cflags=NO_PIE_C + NO_SSP,
    ),
    "17_angr_arbitrary_jump": Level(
        template="17_angr_arbitrary_jump.c.jinja",
        randomize=randomizers.arbitrary_jump,
        # scanf("%s") overflows buffer[8] past the saved return address, so no stack
        # canary. The seed-derived --section-start ldflag (pinning print_good into
        # .secret at a printable address) is appended by generate.py from `_ldflags`.
        cflags=NO_PIE_C + NO_SSP,
    ),
}
