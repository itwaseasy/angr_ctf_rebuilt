# angr_ctf, rebuilt

If you've tried to pick up [angr](https://angr.io), chances are someone pointed you
at [angr_ctf](https://github.com/jakespringer/angr_ctf) — Jake Springer's eighteen
little reverse-engineering challenges, each one teaching exactly one
symbolic-execution idea: find an input that reaches an address, prune the paths that
can't, inject a symbol into a register or onto the stack, fake the heap, hook a
function, merge states, and eventually turn a buffer overflow into an arbitrary read,
write, and jump.

It hasn't aged well. It was written for an angr from several versions ago — back when
`claripy` was still its own package — ships only 32-bit binaries, and a fair number of
its scaffold comments describe behaviour angr 10 no longer has.

So I rebuilt it: the same eighteen levels, the same concepts in the same order,
regenerated from C and brought up to **angr 10**, and built for both **x86-64** and the
original **i386**. The scaffolds and the reference solutions run on angr 10, and every
binary and every solution is validated end to end on both architectures. The prebuilt
binaries are committed, so you need nothing but Python and angr to start.

## What's inside

- `NN_<name>/` — one folder per level, `00` through `17` (plus `12_1`, a second take on
  level 12 I'll get to below). Each holds a `scaffoldNN.py`, the skeleton you fill in;
  a handful split into `scaffoldNN_x86.py` / `scaffoldNN_x64.py` where the solution is
  arch-specific.
- `dist/x64/` and `dist/x86/` — the prebuilt binaries, one per level per arch.
- `solutions/x64/` and `solutions/x86/` — reference answer keys. Spoilers.
- `generator/` — the glue: the seeded C generator, its jinja templates, and the
  CMake/Docker build config.

angr solves the x64 and x86 builds the same way — it reads the ELF, it doesn't run it —
so pick whichever; x86-64 is the easier one to sanity-check, because you can run it
natively.

## Solving a level

You need Python and angr: `pip install -r requirements-solve.txt` (it pins
`angr[unicorn]==10.0.5`).

Each level's folder holds a `scaffoldNN.py`: a commented skeleton of a solution with the
angr-specific parts left blank for you.

- `???` marks a value to supply — usually an address or size you read out of the disassembly.
- `...` marks code to write.
- A `(!)` on its own line flags the spot a comment is telling you to edit.

The comments are the actual lesson — they explain the angr APIs in play and build the
mental model, and they assume you've read the earlier levels, so work through the
folders in order.

The loop:

1. Read the scaffold.
2. Disassemble the binary: `objdump -M intel -d dist/x64/00_angr_find`, or your tool of
   choice. The scaffolds use Intel syntax, so set yours to match.
3. Fill the blanks, then run it: `python 00_angr_find/scaffold00.py dist/x64/00_angr_find`.
   It prints a candidate password.
4. Check it: `echo <password> | dist/x64/00_angr_find` → `Good Job.`

A few levels — the ones whose solution really depends on the calling convention or stack
frame (`04`, `15`, `16`, `17`) — ship two scaffolds, `scaffoldNN_x86.py` and
`scaffoldNN_x64.py`. Pick the one that matches your binary.

> **angr 10, one gotcha:** there's no separate `claripy` package any more — it's vendored.
> Import it as `from angr import claripy`. Most tutorials online still write
> `import claripy`, which fails here.

### Stuck?

Full reference solutions live in `solutions/<arch>/<level>.py` (e.g.
`solutions/x64/00_angr_find.py`) — one per level per arch, no comments, pure spoiler.
Reach for them only after a real attempt; the explanations are in the scaffolds, not
there.

Seven levels (`03`–`06`, `11`, `15`, `16`) carry a second solution, `<level>_angr10.py`.
The original challenge needed a manual trick because old angr couldn't drive a
multi-field `scanf` — angr 10 can, so the `_angr10` version just runs from the entry
point and lets it. The plain solution still does it the hard way, because the hard way
is the thing the level was built to teach.

## Running the binaries

`dist/x64/` runs natively on any x86-64 Linux. `dist/x86/` is the original 32-bit target;
angr doesn't care, but to run one yourself to check an answer you need the 32-bit runtime:

```sh
sudo dpkg --add-architecture i386 && sudo apt install libc6:i386   # Debian/Ubuntu
```

Each binary reads a password on stdin, prints `Good Job.` if it's right and `Try again.`
otherwise. Many levels accept more than one password; you only need one.

## How close to the original is it?

Close. Same levels, same concepts, same difficulty — a solution here teaches exactly what
it does upstream. The per-level compiler and linker flags mirror the original's `gcc` line
for that level, so a rebuilt binary matches the shape of the one it replaces. A few things
changed on purpose:

- **Scaffold comments** were fixed where angr 10 made them wrong, and expanded where the
  original explained too little to learn from. Where the solution is arch-specific, the one
  scaffold became two.
- **`.secret` sections.** The arbitrary read/write/jump levels (`15`–`17`) need a target at
  an address you can type as printable ASCII. Upstream pinned `.rodata`/`.data`/`.text` to a
  hand-picked address and hoped the layout held. I pin a dedicated `.secret` section instead
  (`__attribute__((section(".secret")))` plus `--section-start`), which lands the target at a
  known, printable address every time — and it works for a function too, so `17`'s jump
  target is real executable code.
- **Level 12, split in two.** Upstream taught Veritesting on a 32-iteration loop. In angr 10
  Veritesting no longer merges a loop body, so that no longer works. `12` is now the
  straight-line form Veritesting still collapses; `12_1` keeps the loop and merges the states
  by hand — the technique that does still handle it.
- **Smaller padding.** Two levels padded globals by up to 2^26 bytes (a ~64 MB BSS array
  each) just to shift an address around. 2^20 shifts it just as well without the giant
  allocation.

## Rebuilding

The binaries are committed, so you only need this to roll a fresh randomized variant (a
different seed) or to change a challenge. The build runs in a container, so it's the same
on Linux, macOS, or Windows:

```sh
docker build -t angr-ctf-build -f docker/Dockerfile .
docker run --rm -v "$PWD":/src angr-ctf-build                       # both arches
docker run --rm -e ANGRCTF_SEED=alice -v "$PWD":/src angr-ctf-build  # a variant
```

A seeded Python generator (`generator/`) renders each level's C from a jinja template, and
CMake builds it per arch through a toolchain file. The seed is the whole challenge: the
same seed gives the same binaries, byte for byte. The Docker base is pinned by digest, so
that holds even when the image is rebuilt from scratch — I checked, across a full
`--no-cache` rebuild, that the committed binaries come back identical.

## Credits

All the credit for the challenges goes to [Jake Springer](https://github.com/jakespringer)
for the original [angr_ctf](https://github.com/jakespringer/angr_ctf), and to the
[angr](https://angr.io) team for the tool it teaches. This is just a port that keeps it
running on a modern angr.

Happy hacking!
