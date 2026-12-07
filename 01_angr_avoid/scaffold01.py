# This level adds avoid=, so angr drops the paths that have already failed
# instead of following them. You'll need explore(find=address, avoid=address).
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

  # The password check is compiled into a huge tree of nested branches (13
  # levels deep). With only find=, angr forks the state at every branch and
  # keeps every path, even the ones that have already failed. angr 10 still
  # gets there, but it's 15-20 times slower and keeps hundreds of states alive
  # instead of a few.
  #
  # So also pass avoid=. On each wrong branch the tree calls a small function
  # that kills the path (it clears a flag the success check requires). Point
  # avoid= at that function and angr drops a state as soon as it takes a wrong
  # branch, so the dead subtrees are never explored.
  #
  # The binary is large, but everything you need is near the beginning of the
  # address space:
  #   - print_good_address: the address that prints "Good Job."
  #   - will_not_succeed_address: the function that kills the path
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
