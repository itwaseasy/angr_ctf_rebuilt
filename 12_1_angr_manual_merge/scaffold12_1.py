# In this level you merge the states yourself, where Veritesting can't do it for
# you. You'll need SimulationManager.merge(), called once per step from the
# step_func of .explore(). The rest looks like level 02: explore by what's
# printed to stdout and read the solved stdin. The same script solves both
# binaries.
#
# This is level 12's check with the full 32-iteration loop. Each iteration forks
# on an if, so a plain run heads for 2**32 paths. Veritesting (level 12) would
# normally merge the branches, but in angr 10 it doesn't seem to merge a loop
# body. It forks every path anyway, and raising its loop-unroll limit doesn't
# help (see NOTES.md). So you merge the states yourself: after every step, the
# active states at the same place become one, and the values where they differ
# become if-then-else expressions. The loop is simple (it doesn't branch into
# many different cases), so the states line up and merge back into one on every
# iteration. There are never more than 2 active states, and it solves in a
# couple of seconds, while Veritesting runs out of memory.
#
# To do that, pass a step_func to .explore(). It runs after each step and gets the
# SimulationManager. Call .merge() on it (it combines the states with the same
# merge key: address, callstack and open file descriptors) and return it.

import angr
import sys

def main(argv):
  path_to_binary = argv[1]
  project = angr.Project(path_to_binary)

  initial_state = project.factory.entry_state(
    add_options = { angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
                    angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS}
  )

  simulation = project.factory.simgr(initial_state)

  def is_successful(state):
    stdout_output = state.posix.dumps(sys.stdout.fileno())
    return ???

  def should_abort(state):
    stdout_output = state.posix.dumps(sys.stdout.fileno())
    return ???

  # Merge the active states after every step. explore calls this with the
  # simulation manager, merge() does the merging, and then you return the manager.
  def step_and_merge(simulation_manager):
    simulation_manager.merge(stash='active')
    return simulation_manager

  simulation.explore(find=is_successful, avoid=should_abort, step_func=step_and_merge)

  if simulation.found:
    solution_state = simulation.found[0]
    print(solution_state.posix.dumps(sys.stdin.fileno()).decode())
  else:
    raise Exception('Could not find the solution')

if __name__ == '__main__':
  main(sys.argv)
