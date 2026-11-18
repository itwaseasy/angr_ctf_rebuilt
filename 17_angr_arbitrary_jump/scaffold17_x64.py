# Teaches: exploiting an UNCONSTRAINED state -- when user input overwrites a saved
# return address, the instruction pointer itself becomes symbolic, and you steer it.
# scanf("%s") overflows an 8-byte buffer past read_input's saved return address; once
# that return executes, rip is whatever you wrote. The goal is to jump to print_good
# (which prints "Good Job." and exits -- main never calls it). New ideas: tell angr to
# keep unconstrained states (save_unconstrained), drive the stepping loop yourself
# (explore's find= is never called on an unconstrained state), and constrain the
# symbolic rip to a target address. This is the x64 build, which has a twist: the saved
# return slot is 8 bytes, but print_good sits at a low address whose top 4 bytes are
# zero -- and you can't type a zero byte. You overwrite only the low 4 bytes and let
# scanf's terminating NUL plus the slot's original zero high bytes supply the rest. The
# x86 build has a 4-byte slot and no such twist -- see scaffold17_x86.py.
#
# An unconstrained state occurs when there are too many
# possible branches from a single instruction. This occurs, among other ways,
# when the instruction pointer (on x64, rip) is completely symbolic, meaning
# that user input can control the address of code the computer executes.
# For example, imagine the following pseudo assembly:
#
# mov rax, user_input
# jmp rax
#
# The value of what the user entered dictates the next instruction. This
# is an unconstrained state. It wouldn't usually make sense for the execution
# engine to continue. (Where should the program jump to if rax could be
# anything?) Normally, when Angr encounters an unconstrained state, it throws
# it out. In our case, we want to exploit the unconstrained state to jump to
# a location of our choosing. We will get to how to disable Angr's default
# behavior later.
#
# This challenge represents a classic stack-based buffer overflow attack to
# overwrite the return address and jump to a function that prints "Good Job."
# Our strategy for solving the challenge is as follows:
# 1. Initialize the simulation and ask Angr to record unconstrained states.
# 2. Step through the simulation until we have found a state where rip is
#    symbolic.
# 3. Constrain rip to equal the address of the "print_good" function.

import angr
import sys

def main(argv):
  path_to_binary = argv[1]
  project = angr.Project(path_to_binary)

  # angr-10 note: upstream passed stdin=<a symbolic bitvector> here. In angr 10 that
  # path no longer works with scanf's format parser: handing it a custom stdin object
  # either raises a claripy type error (x86, a 32- vs 64-bit width mismatch inside the
  # parser) or over-constrains the state to unsat (x64). Instead use the DEFAULT symbolic
  # stdin and read the solved bytes back at the very end with state.posix.dumps(0) --
  # the same idiom you used for the no-hook solves in levels 15 and 16.
  # (!)
  initial_state = project.factory.entry_state(
          add_options = {
              angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
              angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS
              }
          )

  # scanf("%s") reads into buffer[8] with no field width, so angr's format parser scans
  # the symbolic stdin and keeps up to buf_symbolic_bytes of the input bytes symbolic
  # (default 60). The overflow only reaches the saved return address if that SYMBOLIC
  # region extends that far, so set this larger than read_input's whole stack frame
  # (buffer -> saved return address -- the distance you read off the disassembly). Too
  # small and the symbolic bytes stop short of the return slot: you get no unconstrained
  # state at all, or one whose pc you cannot steer to print_good. (The parser's other
  # limit, max_str_len, only caps how far it scans for a newline; its default of 128
  # already exceeds any frame this binary can have, so you don't need to touch it.)
  # (!)
  initial_state.libc.buf_symbolic_bytes = ???

  # The save_unconstrained=True parameter specifies to Angr to not throw out
  # unconstrained states. Instead, it will move them to the list called
  # 'simulation.unconstrained'.  Additionally, we will be using a few stashes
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
  # instruction pointer (on x64, rip) is completely symbolic, meaning
  # that user input can control the address of code the computer executes.
  # For example, imagine the following pseudo assembly:
  #
  # mov rax, user_input
  # jmp rax
  #
  # The value of what the user entered dictates the next instruction. This
  # is an unconstrained state. It wouldn't usually make sense for the execution
  # engine to continue. (Where should the program jump to if rax could be
  # anything?) Normally, when Angr encounters an unconstrained state, it throws
  # it out. In our case, we want to exploit the unconstrained state to jump to
  # a location of our choosing.  Check if there are still unconstrained states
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

    # Constrain the instruction pointer to target the print_good function. On x64 rip
    # is 8 bytes, but print_good's (printable) address only fills the low 4; the high
    # 4 must be zero. Constraining rip == print_good makes those high bytes zero for
    # you. Hint: find print_good's address with objdump or
    # project.loader.find_symbol('print_good').
    # (!)
    solution_state.add_constraints(solution_state.regs.rip == ???)

    # You cannot TYPE the zero high bytes of the return slot. The real exploit types
    # the padding and the 4 address bytes, then stops (Enter) -- scanf writes a NUL
    # terminator and the slot's original zero high bytes do the rest. So constrain
    # ONLY the typed bytes (up to and including the 4 address bytes) to the printable
    # range, and make your printed solution exactly that prefix. Figure out how many
    # bytes that is by reverse-engineering read_input's frame (buffer -> saved return
    # address), the same offset that made rip symbolic above.
    # (!)
    typed_length = ???
    packet = solution_state.posix.stdin.content[0][0]
    for i, byte in enumerate(packet.chop(bits=8)):
      if i < typed_length:
        # (!)
        solution_state.add_constraints(byte >= ???, byte <= ???)

    # Read the solved stdin back out (fd 0) and keep just the typed prefix.
    print(solution_state.posix.dumps(0)[:typed_length].decode())
  else:
    raise Exception('Could not find the solution')

if __name__ == '__main__':
  main(sys.argv)
