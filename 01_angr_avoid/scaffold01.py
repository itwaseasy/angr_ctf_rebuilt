# Teaches: pruning the search with avoid= so a branchy check doesn't explode.
# New tool: explore(find=address, avoid=address).
import angr
import sys

def main(argv):
  path_to_binary = ???
  project = angr.Project(path_to_binary)
  initial_state = project.factory.entry_state(
    add_options = { angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
                    angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS}
  )
  simulation = project.factory.simgr(initial_state)

  # Unlike level 00, a single find= address won't get you there in reasonable
  # time. The password check is compiled into a huge tree of nested branches. If
  # you only pass find=, angr forks the state at every branch, so the number of
  # live paths explodes exponentially long before any of them reach the goal.
  #
  # The fix is to also pass avoid=. On each wrong branch the tree calls a small
  # function that dooms the path (it clears a flag the success check requires).
  # Point avoid= at that function and angr discards a state the instant it goes
  # wrong, pruning the dead subtrees early and keeping the search small.
  #
  # The binary is large, but everything you need is near the beginning of the
  # address space:
  #   - print_good_address: the address that prints "Good Job."
  #   - will_not_succeed_address: the path-dooming function to steer away from
  # (!)
  print_good_address = ???
  will_not_succeed_address = ???
  simulation.explore(find=print_good_address, avoid=will_not_succeed_address)

  if simulation.found:
    solution_state = simulation.found[0]
    print(solution_state.posix.dumps(sys.stdin.fileno()).decode())
  else:
    raise Exception('Could not find the solution')

if __name__ == '__main__':
  main(sys.argv)
