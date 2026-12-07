# This level puts symbolic values into global memory at a fixed address. You'll
# need state.memory.store(address, bitvector) to place a symbol where scanf
# would have written it, and solver.eval(bitvector, cast_to=bytes) to get a
# string back (the earlier levels solved for integers).
#
# The program reads four 8-char strings with scanf("%8s %8s %8s %8s") into one
# global buffer, runs each character through a transform, and compares the result
# to a fixed target. You could run from the entry point and let angr handle the
# scanf (angr 10 can do it), but this level is about starting after the read
# and dropping your symbols straight into the global buffer, at the address the
# binary shows scanf writing to.
#
# Unlike in levels 03 and 04, the symbols go into memory, not into registers or
# onto the stack. So there's no stack frame to rebuild and nothing depends on
# the arch: the same script solves the x86 and x86-64 binaries, you only need
# each one's address.

import angr
# angr 10 has no separate claripy package, it's vendored. Import it from angr.
from angr import claripy
import sys

def main(argv):
  path_to_binary = argv[1]
  project = angr.Project(path_to_binary)

  # (!)
  start_address = ???
  initial_state = project.factory.blank_state(
    addr=start_address,
    add_options = { angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
                    angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS}
  )

  # The binary is calling scanf("%8s %8s %8s %8s").
  # (!)
  password0 = claripy.BVS('password0', ???)
  ...

  # Determine the address of the global variable to which scanf writes the user
  # input. The function 'initial_state.memory.store(address, value)' will write
  # 'value' (a bitvector) to 'address' (a memory location, as an integer.) The
  # 'address' parameter can also be a bitvector (and can be symbolic!).
  # (!)
  password0_address = ???
  initial_state.memory.store(password0_address, password0)
  ...

  simulation = project.factory.simgr(initial_state)

  def is_successful(state):
    stdout_output = state.posix.dumps(sys.stdout.fileno())
    return ???

  def should_abort(state):
    stdout_output = state.posix.dumps(sys.stdout.fileno())
    return ???

  simulation.explore(find=is_successful, avoid=should_abort)

  if simulation.found:
    solution_state = simulation.found[0]

    # Solve for the symbolic values. We are trying to solve for a string.
    # Therefore, we will use eval, with named parameter cast_to=bytes
    # which returns bytes that can be decoded to a string instead of an integer.
    # (!)
    solution0 = solution_state.solver.eval(password0,cast_to=bytes).decode()
    ...
    solution = ???

    print(solution)
  else:
    raise Exception('Could not find the solution')

if __name__ == '__main__':
  main(sys.argv)
