"""Level 16 (16_angr_arbitrary_write) generator.

Returns three things, all from the seed:
- expanded_switch_statement: a C `switch (key)` over two random case values, one
  of which runs the `hit` strncpy (into the destination the overflow controls) and
  the rest the `miss` strncpy (into a fixed throwaway buffer).
- secret: the 8-char uppercase reference the program checks password_buffer against.
- an `-Wl,--section-start=.secret=<addr>` flag, under the reserved `_ldflags` key
  (not a template variable, generate.py appends it to the level's ldflags).

The section address is built from four uppercase-letter bytes, so every byte of
it is an ASCII letter you can type. The overflow must spell this address as the
strncpy destination.
"""
from .common import expanded_switch, printable_section_address, random_string


def arbitrary_write(rng):
    samples = rng.sample(range(2**26 - 1), 2)
    switch = expanded_switch(
        rng, "key",
        miss="strncpy(unimportant_buffer, locals.buffer, 16)",
        hit="strncpy(locals.to_copy_to, locals.buffer, 16)",
        samples=samples,
    )
    secret = random_string(rng, 8)
    addr = printable_section_address(rng)
    return {
        "expanded_switch_statement": switch,
        "secret": secret,
        "_ldflags": [f"-Wl,--section-start=.secret=0x{addr:08x}"],
    }
