# This level feeds symbolic input through a file instead of registers, the stack
# or the heap. You build an angr SimFile with a symbolic bitvector as its
# contents, put it into the simulated filesystem under the name the program
# opens, and fread pulls your symbols into the program. You'll need claripy.BVS
# for the contents, angr.storage.SimFile(name, content=bv) and
# state.fs.insert(name, simfile). The same script solves both binaries, only the
# start address differs.
#
# This challenge could, in theory, be solved in multiple ways. However, for the
# sake of learning how to simulate an alternate filesystem, please solve this
# challenge according to the structure provided below. As a challenge, once you have
# an initial solution, try solving this in an alternate way.
#
# Problem description and general solution strategy:
# The binary loads the password from a file using the fread function. If the
# password is correct, it prints "Good Job." In order to keep consistency with
# the other challenges, the input from the console is written to a file in the
# ignore_me function. As the name suggests, ignore it, as it only exists to
# maintain consistency with other challenges.
# We want to:
# 1. Determine the file from which fread reads.
# 2. Use Angr to simulate a filesystem where that file is replaced with our own
#    simulated file.
# 3. Initialize the file with a symbolic value, which will be read with fread
#    and propagated through the program.
# 4. Solve for the symbolic input to determine the password.

import angr
# angr 10 has no separate claripy package, it's vendored. Import it from angr.
from angr import claripy
import sys

def main(argv):
  path_to_binary = argv[1]
  project = angr.Project(path_to_binary)

  start_address = ???
  initial_state = project.factory.blank_state(
    addr=start_address,
    add_options = { angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
                    angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS}
  )

  # Specify some information needed to construct a simulated file. For this
  # challenge, the filename is hardcoded, but in theory, it could be symbolic.
  # Note: to read from the file, the binary calls
  # 'fread(buffer, sizeof(char), 64, file)'.
  # (!)
  filename = ???  # :string
  symbolic_file_size_bytes = ???

  # A file's contents are just a sequence of bytes, and a claripy bitvector is how
  # angr represents a sequence of bytes. So to hand the program a symbolic file we
  # make its contents a symbolic bitvector (BVS): fread copies those bytes into
  # the program, and the solver is free to choose them.
  #
  # Here the whole file is symbolic, so a single BVS the size of the file is all
  # we need. (As in the earlier levels, BVS takes a size in bits, hence the * 8.)
  #
  # If you wanted only part of the file to be symbolic, say a fixed header and then
  # a symbolic field, you'd build the contents with claripy.Concat: the concrete
  # part (plain bytes or a str, Concat turns it into a BVV for you) followed by
  # the symbolic one (a claripy.BVS). A BVS doesn't go anywhere by itself, you
  # have to put it into the contents. This challenge doesn't need any of that,
  # the whole file is symbolic.
  # (!)
  password = claripy.BVS('password', symbolic_file_size_bytes * 8)

  # Construct the symbolic file. The content parameter of SimFile(name,
  # content=...) is the file's initial contents, a string or a bitvector. Pass the
  # symbolic bitvector from above, and the whole file becomes symbolic. angr takes
  # the file size from the bitvector. (The other parameters, size, writable,
  # seekable and has_end, can stay at their defaults here.)
  # (!)
  password_file = angr.storage.SimFile(filename, content=???)

  # Add the symbolic file we created to the symbolic filesystem.
  initial_state.fs.insert(filename, password_file)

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

    solution = solution_state.solver.eval(password,cast_to=bytes).decode()

    print(solution)
  else:
    raise Exception('Could not find the solution')

if __name__ == '__main__':
  main(sys.argv)
