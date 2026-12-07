# Levels 12 and 12_1

The same password check in two forms, solved two ways. The check compares each input
byte against `complex_function(...)` and counts the matches. Every comparison is a
two-way branch, so without merging, the number of states doubles with every byte.

## What's different in angr 10

Veritesting merges the branches of a region back together instead of forking a state
per branch, so the explosion doesn't happen. In angr 10 it does this for
straight-line branches, but not for branches inside a loop. On a loop it forks every
path anyway, and on a long loop the number of states grows until it runs out of
memory.

Upstream's version was a 32-iteration loop solved with `veritesting=True`. That
presumably worked on the older angr this CTF was written for, so the loop case looks
like a regression somewhere between then and angr 10. That's why there are two levels
now: one for what Veritesting still does, and one for the loop.

## Level 12: Veritesting (straight-line branches)

The check is unrolled into 16 independent `if` branches, not a loop. Veritesting
merges after each branch, so there are never more than 2 live states and it solves
in a couple of seconds. Without it, angr ends up with 2**16 = 65536 paths and never
finishes.

## Level 12_1: manual merging (loop)

The same check as a 32-iteration loop. Veritesting can't merge the loop here, and
2**32 paths is hopeless, so the states are merged by hand: once per step, with
`simgr.merge()` in a `step_func`. The loop is simple (both sides of the branch meet
again at the end of each iteration), so the states line up and merge back into
one, and there are never more than 2 live states.

Raising the Veritesting loop-unroll limit doesn't help here. Even on short loops that
fit inside the limit, Veritesting doesn't merge the loop body, it still forks every path
(a plain run and a `veritesting=True` run take about the same time and reach the same
state count). So a bigger limit just means brute-forcing more paths.
