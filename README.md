# angr_ctf, rebuilt

This is Jake Springer's [angr_ctf](https://github.com/jakespringer/angr_ctf) brought up
to [angr](https://angr.io) 10. It's a set of eighteen small challenges, each teaching a
single symbolic-execution idea: reach an address, prune the dead paths, inject a symbol
into a register or onto the stack, fake the heap, hook a function, merge states, and in
the end turn a buffer overflow into an arbitrary read, write and jump.

The original was written for an angr from several versions ago (back when `claripy` was
still its own package), and its binaries are 32-bit only. So it doesn't work with angr 10
out of the box, and some of its comments describe things angr 10 doesn't do anymore. I
wanted to learn angr properly, so I rebuilt it while solving it: the same eighteen levels
(plus a new one, more on that below) with the same concepts in the same order, built for
both x86-64 and the original i386. The scaffolds and the reference solutions are written
for angr 10, and every solution is checked against its binary on both architectures.

The prebuilt binaries are in the repo, so all you need to start is Python and angr.

## What's inside

- `NN_<name>/`: one folder per level, `00` to `17`, plus `12_1`. Each has a
  `scaffoldNN.py`, the skeleton you fill in. Levels `04`, `15`, `16` and `17` have two of
  them, `scaffoldNN_x64.py` and `scaffoldNN_x86.py`, because their solution depends on the
  calling convention or the stack frame. Pick the one that matches your binary.
- `dist/x64/` and `dist/x86/`: the prebuilt binaries, one per level per arch.
- `solutions/x64/` and `solutions/x86/`: the reference solutions. Spoilers.
- `generator/`: the seeded C generator and its jinja templates.
- `CMakeLists.txt`, `cmake/`, `scripts/` and `docker/`: the build.

angr solves the x64 and x86 builds the same way (it reads the ELF, it doesn't run it), so
pick whichever you like. The x64 one is easier to check, because you can run it natively.

## Solving a level

You need Python and angr: `pip install -r requirements-solve.txt` (it pins
`angr[unicorn]==10.0.5`).

Each scaffold is a commented skeleton of a solution with the angr parts left blank:

- `???` is a value to fill in, usually an address or a size from the disassembly.
- `...` is code to write.
- `(!)` on its own line marks the spot a comment asks you to edit.

The comments are the actual lesson. They explain the angr APIs and assume you've read the
earlier levels, so go through the folders in order:

1. Read the scaffold.
2. Disassemble the binary: `objdump -M intel -d dist/x64/00_angr_find` or your tool of
   choice. The scaffolds use Intel syntax, so set yours to match.
3. Fill in the blanks and run it: `python 00_angr_find/scaffold00.py dist/x64/00_angr_find`.
   It prints a candidate password.
4. Check it: `echo <password> | dist/x64/00_angr_find` should print `Good Job.`

One thing to remember: angr 10 has no separate `claripy` package anymore, it's vendored. Import it
with `from angr import claripy`. Most tutorials online still use `import claripy`, which
fails here.

### Stuck?

The reference solutions are in `solutions/<arch>/<level>.py` (e.g.
`solutions/x64/00_angr_find.py`), one per level per arch. They're pure spoilers with no
comments (except an instruction listing in `09`), and all the explanations are in the
scaffolds, so give it a real try first.

Seven levels (`03`-`06`, `11`, `15`, `16`) have a second solution, `<level>_angr10.py`.
According to the original comments, old angr couldn't drive a multi-field `scanf`, so
these levels needed a manual trick. angr 10 just does it, so the `_angr10` version runs
from the entry point and lets angr handle the input. The plain solution still does it the
hard way, because that's what the level teaches.

## Running the binaries

The binaries need glibc 2.34 or newer (2.38 for level `01`, which uses `__isoc23_scanf`),
so `dist/x64/` runs natively on a recent x86-64 Linux. Level `13` is static and doesn't
care. `dist/x86/` is the original 32-bit target. angr doesn't care either, but to run one
yourself you need the 32-bit libc:

```sh
sudo dpkg --add-architecture i386 && sudo apt install libc6:i386   # Debian/Ubuntu
```

Each binary reads a password on stdin and prints `Good Job.` if it's right or `Try again.`
otherwise. Many levels accept more than one password, but you only need one.

## How close to the original is it?

Close. Same levels, same concepts and difficulty, and the per-level compiler and linker
flags follow the original's `gcc` line for that level. A few things changed on purpose:

- Scaffold comments. Fixed where angr 10 made them wrong, and expanded where the original
  explained too little. Where the solution depends on the arch, one scaffold became two.
- `.secret` sections. The arbitrary read/write/jump levels (`15`-`17`) need a target at an
  address you can type as printable ASCII. Upstream pinned a whole section (`.rodata`,
  `.data` or `.text`) to a random printable address and hoped the layout held. Here the
  target goes into its own `.secret` section (`__attribute__((section(".secret")))` plus
  `--section-start`), so it always lands at the right address. It works for a function
  too, so level `17`'s jump target is real executable code.
- Level 12, split in two. Upstream taught Veritesting on a 32-iteration loop. In angr 10
  Veritesting doesn't seem to merge a loop body anymore, so the loop just forks until it
  runs out of memory. Level `12` is now the straight-line form that Veritesting still
  collapses, and `12_1` keeps the loop and merges the states by hand.
  `12_angr_veritesting/NOTES.md` has the details.
- Smaller padding. Levels `05` and `06` padded globals by up to 2^26 bytes (a 64 MB BSS
  array each) just to move an address around. 2^20 moves it just as well.

## Rebuilding

You only need this for a new randomized variant (another seed) or to change a challenge.
The build runs in a container:

```sh
docker build --platform linux/amd64 -t angr-ctf-build -f docker/Dockerfile .
docker run --rm --platform linux/amd64 -v "$PWD":/src angr-ctf-build                        # both arches
docker run --rm --platform linux/amd64 -e ANGRCTF_SEED=alice -v "$PWD":/src angr-ctf-build  # a variant
```

A seeded Python generator (`generator/`) renders each level's C from a jinja template, and
CMake builds it per arch through a toolchain file. The same seed gives the same binaries,
byte for byte. The Docker base is pinned by digest, and apt by the Debian snapshot that
base was made from, so a freshly built image rebuilds all 40 committed binaries
identically.

## Credits

All the credit for the challenges goes to [Jake Springer](https://github.com/jakespringer)
for the original [angr_ctf](https://github.com/jakespringer/angr_ctf), and to the
[angr](https://angr.io) team for the tool itself. This is just a port that keeps it running
on a modern angr.

Happy hacking!
