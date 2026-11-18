# Levels 12 and 12_1

Same password check, in two forms, solved two ways. The check compares each input
byte against `complex_function(...)` and counts the matches; every comparison is a
two-way branch, so without merging the state count doubles per byte and blows up.

## The angr 10 catch

Veritesting merges the branches of a region back together instead of forking a state
per branch, so the explosion doesn't happen. In angr 10 it does this for
straight-line branches, but **not** for branches inside a loop — on a loop it forks
every path anyway (and on a long loop it grows until it runs out of memory).

Upstream's version was a 32-iteration loop solved with `veritesting=True`. That
presumably worked on the older angr this CTF was written for, so the loop case looks
like a regression somewhere between then and angr 10. That split is why there are two
levels.

## Level 12 — veritesting (straight-line branches)

The check is unrolled into 16 independent `if` branches, not a loop. Veritesting
merges after each branch, so the number of live states stays at ~2 and it solves in a
couple of seconds. Without it, the 2**16 = 65536 paths don't finish. This
straight-line shape is what veritesting still handles in angr 10.

## Level 12_1 — manual merging (loop)

The same check as a 32-iteration loop. Veritesting can't merge the loop here, and
2**32 paths is hopeless, so the states are merged by hand: once per step, with
`simgr.merge()` in a `step_func`. The loop is simple — the branch reconverges each
iteration — so the states line up and merge back into one, and the number of live
states stays tiny.

Raising veritesting's loop-unroll limit doesn't rescue this. Even on short loops that
fit inside the limit, veritesting doesn't merge the loop body — it still forks every
path (a plain run and a `veritesting=True` run take about the same time and reach the
same state count). So a bigger limit just means brute-forcing more paths.
