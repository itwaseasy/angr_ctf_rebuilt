# This level exploits an unconstrained state. When user input overwrites a saved return
# address, the instruction pointer itself becomes symbolic, and you decide where it
# goes. scanf("%s") overflows an 8-byte buffer past the saved return address of
# read_input, so once that return executes, eip is whatever you wrote. The goal is to
# jump to print_good (it prints "Good Job." and exits, and main never calls it). You
# tell angr to keep unconstrained states (save_unconstrained), run the stepping loop
# yourself (explore's find= is never called on an unconstrained state), and constrain
# the symbolic eip to a target address.
#
# This is the x86 build: the saved return address is 4 bytes, so eip is just the
# (printable) address of print_good. The x64 build has an 8-byte slot and one more
# problem, see scaffold17_x64.py.
#
# An unconstrained state occurs when there are too many
# possible branches from a single instruction. This occurs, among other ways,
# when the instruction pointer (on x86, eip) is completely symbolic, meaning
# that user input can control the address of code the computer executes.
# For example, imagine the following pseudo assembly:
#
# mov eax, user_input
# jmp eax
#
# The value of what the user entered dictates the next instruction. This
# is an unconstrained state. It wouldn't usually make sense for the execution
# engine to continue. (Where should the program jump to if eax could be
# anything?) Normally, when Angr encounters an unconstrained state, it throws
# it out. In our case, we want to exploit the unconstrained state to jump to
# a location of our choosing. We will get to how to disable Angr's default
# behavior later.
#
# This challenge represents a classic stack-based buffer overflow attack to
# overwrite the return address and jump to a function that prints "Good Job."
# Our strategy for solving the challenge is as follows:
# 1. Initialize the simulation and ask Angr to record unconstrained states.
# 2. Step through the simulation until we have found a state where eip is
#    symbolic.
# 3. Constrain eip to equal the address of the "print_good" function.

import angr
import sys

def main(argv):
  path_to_binary = argv[1]
  project = angr.Project(path_to_binary)

  # A note on angr 10: upstream passed stdin=<a symbolic bitvector> here. In angr 10
  # this doesn't work with the scanf format parser anymore. A custom stdin object either
  # raises a claripy type error (x86, a 32- vs 64-bit width mismatch inside the parser)
  # or makes the state unsat (x64). So use the default symbolic stdin, and read the
  # solved bytes back at the very end with state.posix.dumps(0), as in the early levels
  # (00-02).
  # (!)
  initial_state = project.factory.entry_state(
          add_options = {
              angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
              angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS
              }
          )

  # scanf("%s") reads into buffer[8] with no field width, so angr's format parser scans
  # the symbolic stdin and keeps up to buf_symbolic_bytes of the input bytes symbolic
  # (default 60). The overflow only reaches the saved return address if that symbolic
  # region goes that far, so set this larger than read_input's whole stack frame (from
  # the buffer to the saved return address, the distance you read off the disassembly).
  # If it's too small, the symbolic bytes stop before the return slot, and you get no
  # unconstrained state at all, or one whose pc you can't point at print_good. (The
  # parser's other limit, max_str_len, only caps how far it scans for a newline. Its
  # default of 128 is already bigger than any frame this binary can have, so you don't
  # need to touch it.)
  # (!)
  initial_state.libc.buf_symbolic_bytes = ???

  # The save_unconstrained=True parameter specifies to Angr to not throw out
  # unconstrained states. Instead, it will move them to the list called
  # 'simulation.unconstrained'. Additionally, we will be using a few stashes
  # that are not included by default, such as 'found' and 'not_needed'. You will
  # see how these are used later.
  # (!)
  simulation = project.factory.simgr(
    initial_state,
    save_unconstrained=???,
    stashes={
      'active' : [???],
      'unconstrained' : [],
      'found' : [],
      'not_needed' : []
    }
  )

  # Explore will not work for us, since the method specified with the 'find'
  # parameter will not be called on an unconstrained state. Instead, we want to
  # explore the binary ourselves. To get started, construct an exit condition
  # to know when the simulation has found a solution. We will later move
  # states from the unconstrained list to the simulation.found list.
  # Create a boolean value that indicates a state has been found.
  def has_found_solution():
    return simulation.found

  # An unconstrained state occurs when there are too many possible branches
  # from a single instruction. This occurs, among other ways, when the
  # instruction pointer (on x86, eip) is completely symbolic, meaning
  # that user input can control the address of code the computer executes.
  # For example, imagine the following pseudo assembly:
  #
  # mov eax, user_input
  # jmp eax
  #
  # The value of what the user entered dictates the next instruction. This
  # is an unconstrained state. It wouldn't usually make sense for the execution
  # engine to continue. (Where should the program jump to if eax could be
  # anything?) Normally, when Angr encounters an unconstrained state, it throws
  # it out. In our case, we want to exploit the unconstrained state to jump to
  # a location of our choosing. Check if there are still unconstrained states
  # by examining the simulation.unconstrained list.
  # (!)
  def has_unconstrained_to_check():
    return ???

  # The list simulation.active is a list of all states that can be explored
  # further.
  # (!)
  def has_active():
    return ???

  while (has_active() or has_unconstrained_to_check()) and (not has_found_solution()):
    for unconstrained_state in simulation.unconstrained:
        # Look for unconstrained states and move them to the 'found' stash.
        # A 'stash' should be a string that corresponds to a list that stores
        # all the states that the state group keeps. Values include:
        #  'active' = states that can be stepped
        #  'deadended' = states that have exited the program
        #  'errored' = states that encountered an error with Angr
        #  'unconstrained' = states that are unconstrained
        #  'found' = solutions
        #  anything else = whatever you want, perhaps you want a 'not_needed',
        #                  you can call it whatever you want
        # (!)
      simulation.move('unconstrained', 'found')

    # Advance the simulation.
    simulation.step()

  if simulation.found:
    solution_state = simulation.found[0]

    # Constrain the instruction pointer to target the print_good function. On x86
    # the whole saved return address is 4 bytes, and print_good's address (pinned to
    # printable bytes) fits it directly. Hint: find print_good's address with objdump
    # or project.loader.find_symbol('print_good').
    # (!)
    solution_state.add_constraints(solution_state.regs.eip == ???)

    # Constrain the symbolic input to the printable range (capital letters), so that you
    # can type the solution. The bytes scanf read are in
    # solution_state.posix.stdin.content, as tuples of (data, size). Constrain each byte
    # with chop(bits=8), like you did in levels 15 and 16.
    # (!)
    for packet, _size in solution_state.posix.stdin.content:
      for byte in packet.chop(bits=8):
        solution_state.add_constraints(byte >= ???, byte <= ???)

    # Read the solved stdin back out (fd 0).
    print(solution_state.posix.dumps(0).decode())
  else:
    raise Exception('Could not find the solution')

if __name__ == '__main__':
  main(sys.argv)
