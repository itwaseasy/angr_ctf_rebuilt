# This level is about Veritesting. It analyzes a region with lots of branches
# statically and merges the paths through it, instead of forking a state on every
# branch. Turning it on is just veritesting=True in factory.simgr, the rest looks
# like level 02: explore by what's printed to stdout and read the solved stdin.
# The same script solves both binaries.
#
# The password check is 16 independent ifs, each bumping a counter. Without
# Veritesting, angr forks the state at every if, so you end up with 2**16 = 65536
# paths and the search never finishes. With it, the branches merge back into one
# state after each if, and it solves in a couple of seconds.
#
# A note on angr 10: upstream's check was a 32-iteration loop solved with
# Veritesting on older angr. In angr 10 Veritesting doesn't seem to merge a loop
# body anymore, it forks every path anyway. It still merges straight-line
# branches, so the check here is unrolled into 16 ifs (NOTES.md has the details).
# Level 12_1 keeps the loop and merges the states by hand, which still works in
# angr 10.

import angr
import sys
import logging

# Veritesting builds its own CFG from a new state that doesn't have the SYMBOL_FILL
# options set below, so it warns about reading unspecified registers (es/gs on
# x86, ftop on x86-64). The warnings are harmless, and the entry_state options
# can't reach that internal state, so we just silence this one logger.
logging.getLogger('angr.storage.memory_mixins.default_filler_mixin').setLevel(logging.ERROR)

def main(argv):
  path_to_binary = argv[1]
  project = angr.Project(path_to_binary)

  initial_state = project.factory.entry_state(
    add_options = { angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
                    angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS}
  )

  # Turn on Veritesting when you build the simulation manager. That's the only new
  # thing in this level.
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
