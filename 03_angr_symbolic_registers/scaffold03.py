# Teaches: injecting symbolic values into REGISTERS from a blank_state. New tools:
# blank_state at a chosen address, claripy.BVS, state.regs.<name> = bitvector,
# solver.eval.
#
# This program reads three values with scanf("%x %x %x") and checks that, after
# some math, all three come out zero. You *could* let angr run from the start and
# drive the scanf (angr 10 handles multi-value scanf fine) — but the skill this
# level teaches is different: starting execution partway through the program and
# injecting symbolic values yourself.
#
# You will tell the engine to begin right after get_user_input() returns (using
# blank_state, not entry_state), create a symbolic bitvector per input, and place
# each one directly into the register that holds it. This is the tool you reach
# for when the real input path is something angr can't or shouldn't execute: a
# custom reader, an unsupported call, or setup code you'd rather skip.

import angr
# angr 10 has no separate claripy package; it's vendored. Import it from angr.
from angr import claripy
import sys

def main(argv):
  path_to_binary = argv[1]
  project = angr.Project(path_to_binary)

  # Sometimes, you want to specify where the program should start. The variable
  # start_address will specify where the symbolic execution engine should begin.
  # Note that we are using blank_state, not entry_state.
  # (!)
  start_address = ???  # :integer (probably hexadecimal)
  initial_state = project.factory.blank_state(
    addr=start_address,
    add_options = { angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
                    angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS}
  )

  # Create a symbolic bitvector (the datatype Angr uses to inject symbolic
  # values into the binary.) The first parameter is just a name Angr uses
  # to reference it.
  # You will have to construct multiple bitvectors. Copy the two lines below
  # and change the variable names. To figure out how many (and of what size)
  # you need, disassemble the binary and determine the format parameter passed
  # to scanf.
  # (!)
  password0_size_in_bits = ???  # :integer
  password0 = claripy.BVS('password0', password0_size_in_bits)
  ...

  # Set a register to a symbolic value. This is one way to inject symbols into
  # the program.
  # initial_state.regs stores a number of convenient attributes that reference
  # registers by name. For example, to set eax to password0, use:
  #
  # initial_state.regs.eax = password0
  #
  # You will have to set multiple registers to distinct bitvectors. Copy and
  # paste the line below and change the register. To determine which registers
  # to inject which symbol, disassemble the binary and look at the instructions
  # immediately following the call to scanf.
  #
  # Note: match the bitvector size to the register you assign it to. A register
  # like eax is 32 bits; a 64-bit register like r13 needs a 64-bit bitvector (or
  # assign to its 32-bit sub-register). The scanf format (%x) tells you the input
  # is 32-bit — how that maps to the register depends on the arch you're solving.
  # (!)
  initial_state.regs.??? = password0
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

    # Solve for the symbolic values. If there are multiple solutions, we only
    # care about one, so we can use eval, which returns any (but only one)
    # solution. Pass eval the bitvector you want to solve for.
    # (!)
    solution0 = solution_state.solver.eval(password0)
    ...

    # Aggregate and format the solutions you computed above, and then print
    # the full string. Pay attention to the order of the integers, and the
    # expected base (decimal, octal, hexadecimal, etc).
    solution = ???  # :string
    print(solution)
  else:
    raise Exception('Could not find the solution')

if __name__ == '__main__':
  main(sys.argv)
