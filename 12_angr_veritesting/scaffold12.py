# Teaches: taming path explosion with Veritesting, which statically analyses a
# branch-heavy region and merges the paths through it instead of forking a state per
# branch. New tool: the veritesting=True flag on factory.simgr. Everything else is
# the level-02 pattern -- explore by a stdout predicate, read the solved stdin.
# Arch-independent; the same script solves both binaries.
#
# The password check is 16 independent if branches, each bumping a counter. On its
# own, angr forks the state at every if, so by the end there are 2**16 = 65536 live
# paths and the search doesn't finish. Veritesting merges the branches back into a
# single state at each join, so the explosion never happens -- it solves in a couple
# of seconds. Turning it on is a single keyword; the rest looks like level 02.
#
# angr-10 note: upstream's check was a 32-iteration loop, solved with veritesting on
# older angr. Under angr 10 veritesting no longer merges a loop body -- it forks
# every path anyway -- which looks like a regression (where exactly is unclear; see
# NOTES.md). It still merges straight-line branches, so the check here is unrolled
# into 16 ifs. Level 12_1 keeps the loop form and merges states by hand, the
# technique that still handles a loop in angr 10.

import angr
import sys
import logging

# Veritesting builds its own CFG from a fresh state that doesn't carry the SYMBOL_FILL
# options set below, so it warns about reading unspecified registers (es/gs on x86).
# Harmless, and your entry_state options can't reach that internal state -- so just
# quiet this one logger.
logging.getLogger('angr.storage.memory_mixins.default_filler_mixin').setLevel(logging.ERROR)

def main(argv):
  path_to_binary = argv[1]
  project = angr.Project(path_to_binary)

  initial_state = project.factory.entry_state(
    add_options = { angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
                    angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS}
  )

  # The one new idea in this level: enable Veritesting when you build the manager.
  simulation = project.factory.simgr(initial_state, veritesting=True)

  def is_successful(state):
    stdout_output = state.posix.dumps(sys.stdout.fileno())
    return ???

  def should_abort(state):
    stdout_output = state.posix.dumps(sys.stdout.fileno())
    return ???

  simulation.explore(find=is_successful, avoid=should_abort)

  if simulation.found:
    solution_state = simulation.found[0]
    print(solution_state.posix.dumps(sys.stdin.fileno()).decode())
  else:
    raise Exception('Could not find the solution')

if __name__ == '__main__':
  main(sys.argv)
