# Teaches: feeding symbolic input through a FILE instead of registers/stack/heap.
# You build an angr SimFile whose contents are a symbolic bitvector, insert it into
# the simulated filesystem under the name the program opens, and let fread pull your
# symbols into the program. New tools: a claripy BVS used as file contents,
# angr.storage.SimFile(name, content=bv), and state.fs.insert(name, simfile).
# Arch-independent: the same script solves both binaries; only the start address
# differs.

# This challenge could, in theory, be solved in multiple ways. However, for the
# sake of learning how to simulate an alternate filesystem, please solve this
# challenge according to structure provided below. As a challenge, once you have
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
#    and propogated through the program.
# 4. Solve for the symbolic input to determine the password.

import angr
# angr 10 has no separate claripy package; it's vendored. Import it from angr.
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
  # make its contents a *symbolic* bitvector (BVS): fread copies those bytes into
  # the program, and the solver is free to choose them.
  #
  # Here we make the ENTIRE file symbolic, so a single BVS the size of the file is
  # all we need. (As on earlier levels, BVS takes a size in BITS -- hence the * 8.)
  #
  # If you only wanted *part* of a file symbolic -- say a fixed header followed by a
  # symbolic field -- you would build the contents with claripy.Concat, joining the
  # concrete part (plain bytes/str, which Concat wraps into a BVV for you) with the
  # symbolic field (a claripy.BVS). Note that creating a BVS on its own does not
  # splice it into anything; you have to place it. For this challenge you don't need
  # that -- the whole file is symbolic.
  # (!)
  password = claripy.BVS('password', symbolic_file_size_bytes * 8)

  # Construct the symbolic file. SimFile(name, content=...) takes the file's initial
  # contents in its content parameter, which is simply a string or a bitvector. Pass
  # the symbolic bitvector we created above and the whole file becomes symbolic; its
  # size is inferred from the bitvector. (The other parameters -- size, writable,
  # seekable, has_end -- have sensible defaults we don't need to touch here.)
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
