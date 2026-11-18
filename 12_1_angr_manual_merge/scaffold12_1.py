# Teaches: taming path explosion by merging states yourself, when Veritesting can't.
# New tool: SimulationManager.merge(), driven once per step via the step_func hook of
# .explore(). Everything else is the level-02 pattern -- explore by a stdout
# predicate, read the solved stdin. Arch-independent; the same script solves both.
#
# This is level 12's check with the full 32-iteration loop. Each iteration forks on
# an if, so naive exploration heads for 2**32 paths. Veritesting (level 12) would
# normally collapse branches, but in angr 10 it doesn't merge a loop body at all --
# it forks every path regardless, and raising its loop-unroll limit doesn't help
# (see NOTES.md). Instead, merge the states yourself: after every step,
# fold all the active states that sit at the same place back into one, combining
# their divergent data with if-then-else expressions. The loop is simple -- it
# doesn't branch into many genuinely different cases -- so the states line up and
# merge cleanly each iteration, the active stash stays tiny, and this runs much
# faster here than veritesting would.
#
# Mechanism: pass a step_func to .explore(). It runs after each step and gets the
# SimulationManager; call .merge() on it (fuses states sharing a merge point -- same
# address + callstack) and hand it back.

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

  # The one new idea in this level: fuse the active states after every step. explore
  # calls this with the manager; merge() does the fusing, then return the manager.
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
