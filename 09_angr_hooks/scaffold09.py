# This level replaces a function with your own Python code using a hook, so angr
# runs your version instead of the real one (which would blow up the number of
# paths). You hook the call with @project.hook(addr, length=n), which skips n
# bytes, set the return value through state.regs, and use claripy.If(cond,
# then, else) for the branch, because a Python if/else doesn't work on symbolic
# values. angr handles both scanfs itself, so you start from entry_state and
# read the input from stdin at the end. The x64 and x86 solutions differ only
# in the hook address and the skip length.
#
# This level performs the following computations:
#
# 1. Get 16 bytes of user input and encrypt it.
# 2. Save the result of check_equals_AABBCCDDEEFFGGHH (or similar)
# 3. Get another 16 bytes from the user and encrypt it.
# 4. Check that it's equal to a predefined password.
#
# The ONLY part of this program that we have to worry about is #2. We will be
# replacing the call to check_equals_ with our own version, using a hook, since
# check_equals_ will run too slowly otherwise.

import angr
# angr 10 has no separate claripy package, it's vendored. Import it from angr.
from angr import claripy
import sys

def main(argv):
  path_to_binary = argv[1]
  project = angr.Project(path_to_binary)

  # Since Angr can handle the initial call to scanf, we can start from the
  # beginning.
  initial_state = project.factory.entry_state(
    add_options = { angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
                    angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS}
  )

  # Hook the address of where check_equals_ is called.
  # (!)
  check_equals_called_address = ???

  # The length parameter of project.hook specifies how many bytes the execution
  # engine should skip after completing the hook. This will allow hooks to
  # replace certain instructions (or groups of instructions). Determine the
  # instructions involved in calling check_equals_, and then determine how many
  # bytes are used to represent them in memory. This will be the skip length.
  # (!)
  instruction_to_skip_length = ???
  @project.hook(check_equals_called_address, length=instruction_to_skip_length)
  def skip_check_equals_(state):
    # Determine the address where user input is stored. It is passed as a
    # parameter to the check_equals_ function. Then, load the string. Reminder:
    # int check_equals_(char* to_check, size_t length) { ...
    user_input_buffer_address = ??? # :integer, probably hexadecimal
    user_input_buffer_length = ???

    # Reminder: state.memory.load will read the stored value at the address
    # user_input_buffer_address of byte length user_input_buffer_length.
    # It will return a bitvector holding the value. This value can either be
    # symbolic or concrete, depending on what was stored there in the program.
    user_input_string = state.memory.load(
      user_input_buffer_address,
      user_input_buffer_length
    )

    # Determine the string this function is checking the user input against.
    # It's encoded in the name of this function; decompile the program to find
    # it.
    check_against_string = ??? # :string

    # A C int is returned in eax on both arches. On i386 eax is the return
    # register. On x86-64 it's rax, and an int comes back in its low 32 bits,
    # which is eax. So setting eax is correct either way.
    # (One thing about angr: a real `mov eax, ...` on x86-64 zero-extends into rax,
    # but assigning state.regs.eax here writes only the low 32 bits and leaves the
    # top half of rax as it was. It doesn't matter here, because the code after
    # the call reads only eax, but don't count on the upper half of rax being
    # cleared.)
    # We need to set eax to 1 if check_against_string == user_input_string and 0
    # otherwise.
    # However, since we are describing an equation to be used by z3 (not to be
    # evaluated immediately), we cannot use Python if else syntax. Instead, we
    # have to use claripy's built in function that deals with if statements.
    # claripy.If(expression, ret_if_true, ret_if_false) will output an
    # expression that evaluates to ret_if_true if expression is true and
    # ret_if_false otherwise.
    # Think of it like the Python "value0 if expression else value1".
    state.regs.eax = claripy.If(
      user_input_string == check_against_string,
      claripy.BVV(1, 32),
      claripy.BVV(0, 32)
    )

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

    # Since we are allowing Angr to handle the input, retrieve it by printing
    # the contents of stdin. Use one of the early levels as a reference.
    solution = ???
    print(solution)
  else:
    raise Exception('Could not find the solution')

if __name__ == '__main__':
  main(sys.argv)
