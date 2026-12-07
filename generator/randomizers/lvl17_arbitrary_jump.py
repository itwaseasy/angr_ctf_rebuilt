"""Level 17 (17_angr_arbitrary_jump) generator.

Returns, all from the seed:
- padding0, padding1: the sizes (0..32 bytes) of two stack arrays that sit around the
  overflowed `buffer[8]` in read_input(), so the offset from the input to the saved
  return address changes with the seed.
- an `-Wl,--section-start=.secret=<addr>` flag, under the reserved `_ldflags` key
  (not a template variable, generate.py appends it to the level's ldflags).

The section address is built from four uppercase-letter bytes, so every byte of
it is an ASCII letter you can type. The overflow must spell this address as the
return address it overwrites, so the return jumps into print_good, the only
thing in .secret.
"""
from .common import printable_section_address


def arbitrary_jump(rng):
    padding0 = rng.randint(0, 32)
    padding1 = rng.randint(0, 32)
    addr = printable_section_address(rng)
    return {
        "padding0": padding0,
        "padding1": padding1,
        "_ldflags": [f"-Wl,--section-start=.secret=0x{addr:08x}"],
    }
