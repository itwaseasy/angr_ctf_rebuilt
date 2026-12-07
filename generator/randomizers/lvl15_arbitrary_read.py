"""Level 15 (15_angr_arbitrary_read) generator.

Returns two things, both from the seed:
- expanded_switch_statement: a C `switch (key)` over two random case values
  (sampled from range(2**26 - 1), matching upstream), exactly one of which gets the
  `hit` statement and the rest (and the default) the `miss` statement.
- an `-Wl,--section-start=.secret=<addr>` flag, under the reserved `_ldflags` key
  (not a template variable, generate.py appends it to the level's ldflags).

The section address is built from four uppercase-letter bytes, so every byte of
it is an ASCII letter you can type.
"""
from .common import expanded_switch, printable_section_address


def arbitrary_read(rng):
    samples = rng.sample(range(2**26 - 1), 2)
    switch = expanded_switch(
        rng, "key",
        miss="puts(try_again)",
        hit="puts(locals.to_print)",
        samples=samples,
    )
    addr = printable_section_address(rng)
    return {
        "expanded_switch_statement": switch,
        "_ldflags": [f"-Wl,--section-start=.secret=0x{addr:08x}"],
    }
