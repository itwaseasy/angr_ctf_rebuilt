# This level puts symbolic values onto the stack. You start in the middle of a
# function, after the input is read, and rebuild the stack frame yourself, so
# that your symbols land where the local variables live. You'll need
# blank_state at a chosen address, rbp/rsp and memory.store.
#
# This is the x86-64 version. It follows the System V AMD64 ABI, which differs
# from i386 (see scaffold04_x86.py) in two ways that matter here:
#   1. scanf's arguments go in registers (rdi, rsi, rdx), not on the stack. So
#      there's no instruction after the call that cleans up the pushed
#      arguments, and nothing to skip.
#   2. The two uint32_t locals sit right next to each other at the top of the
#      frame, at rbp-0x4 and rbp-0x8.
#
# This challenge will be more challenging than the previous challenges that you
# have encountered thus far. Since the goal of this CTF is to teach symbolic
# execution and not how to construct stack frames, these comments will work you
# through understanding what is on the stack.
#   ! ! !
# IMPORTANT: Any addresses in this script aren't necessarily right! Disassemble
#            the binary yourself to determine the correct addresses!
#   ! ! !

import angr
# angr 10 has no separate claripy package, it's vendored. Import it from angr.
from angr import claripy
import sys

def main(argv):
  path_to_binary = argv[1]
  project = angr.Project(path_to_binary)

  # We want to begin right after the call to scanf, in the middle of handle_user.
  # Disassembling it shows (addresses will differ in your build):
  #   sub    rsp, 0x10                  ; reserve the 0x10-byte frame
  #   lea    rdx, [rbp-0x8]             ; &user_int1  -> 3rd scanf arg (rdx)
  #   lea    rax, [rbp-0x4]
  #   mov    rsi, rax                   ; &user_int0  -> 2nd scanf arg (rsi)
  #   mov    edi, 0x402007              ; format str  -> 1st scanf arg (rdi)
  #   mov    eax, 0x0
  #   call   0x401050 <__isoc99_scanf@plt>
  #   mov    eax, [rbp-0x4]             ; <-- start here: user_int0 is read from rbp-0x4
  #
  # Unlike on i386, the arguments went in registers, so there's no instruction
  # after the call that cleans up the stack. Start on the first instruction that
  # uses the scanned values (the mov from rbp-0x4).
  # (!)
  start_address = ???
  initial_state = project.factory.blank_state(
    addr=start_address,
    add_options = { angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
                    angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS}
  )

  # We jumped into the middle of the function, so the frame that the prologue
  # (push rbp / mov rbp, rsp / sub rsp, 0x10) builds isn't there. We only
  # rebuild what we need: use the current rsp as rbp, then lower rsp by the same
  # 0x10 the prologue does. After that, the frame looks like this (higher
  # addresses on top):
  #
  #            /-------- The stack --------\
  # rbp ->     |  (frame base / saved rbp) |
  #            |---------------------------|
  # rbp - 0x04 |   user_int0  (first  %u)  |   <- scanf wrote this (via arg rsi)
  #            |---------------------------|
  # rbp - 0x08 |   user_int1  (second %u)  |   <- scanf wrote this (via arg rdx)
  #            |---------------------------|
  # rbp - 0x0c |         (unused)          |
  #            |---------------------------|
  # rsp ->     |        rbp - 0x10         |
  #            \---------------------------/
  #
  # Both locals are 4 bytes and sit next to each other at the top of the frame.
  initial_state.regs.rbp = initial_state.regs.rsp
  initial_state.regs.rsp = initial_state.regs.rsp - 0x10

  # Each input is a 32-bit uint (scanf("%u")). Create one bitvector per input.
  # (angr 10 can handle scanf("%u %u") by itself, but the point of this level is
  # to rebuild the frame and place the symbols yourself.)
  # (!)
  password0 = claripy.BVS('password0', ???)
  ...

  # Place each symbol where scanf would have written it. On x86 you could push
  # the values, because a push is 4 bytes, one uint. On x86-64 stack_push always
  # writes 8 bytes, and angr 10 refuses a 32-bit bitvector ("Not enough data for
  # store"). So write each one directly to its stack slot with memory.store
  # instead.
  #
  #   initial_state.memory.store(address, bitvector,
  #                              endness=project.arch.memory_endness)
  #
  # The endness argument matters: x86-64 is little-endian, and without it the
  # bytes end up reversed. Figure out which local holds which input from the
  # disassembly above, and store each symbol at the right offset from rbp.
  # (!)
  initial_state.memory.store(
    initial_state.regs.rbp - ???, password0,
    endness=project.arch.memory_endness)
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

    solution0 = solution_state.solver.eval(password0)
    ...

    # Format the solutions as scanf("%u %u") expects (decimal, in the right order).
    solution = ???
    print(solution)
  else:
    raise Exception('Could not find the solution')

if __name__ == '__main__':
  main(sys.argv)
