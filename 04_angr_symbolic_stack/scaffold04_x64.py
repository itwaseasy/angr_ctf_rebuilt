# Teaches: injecting symbolic values onto the STACK. You start in the middle of a
# function (after the input is read) and reconstruct the stack frame yourself, so
# your symbols land where the local variables live. New tools: blank_state at a
# chosen address, and writing the stack via rsp/rbp + memory.store.
#
# The stack layout here follows the System V AMD64 ABI, which differs from i386
# (see scaffold04_x86.py) in two ways that matter for this level:
#   1. scanf's arguments are passed in REGISTERS (rdi, rsi, rdx), not pushed on
#      the stack. So there is no "clean up the pushed args" instruction after the
#      call — nothing to skip.
#   2. The two uint32_t locals are packed tightly near the top of the frame, at
#      rbp-0x4 and rbp-0x8.
#
# This challenge is more involved than the earlier ones. Since the goal is to
# teach symbolic execution and not x86-64 stack frames, these comments walk you
# through what the stack looks like and where your symbols need to go.
#   ! ! !
# IMPORTANT: The addresses/offsets below are from one build. Disassemble YOUR
#            binary (objdump -M intel -d) to confirm them!
#   ! ! !

import angr
# angr 10 has no separate claripy package; it's vendored. Import it from angr.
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
  #   call   0x401050 <__isoc99_scanf@plt>
  #   mov    eax, [rbp-0x4]             ; <-- start here: user_int0 is read from rbp-0x4
  #
  # Unlike i386, the args went in registers, so there is NO stack-cleanup
  # instruction after the call. Start on the first instruction that uses the
  # scanned values (the mov from rbp-0x4).
  # (!)
  start_address = ???
  initial_state = project.factory.blank_state(
    addr=start_address,
    add_options = { angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
                    angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS}
  )

  # We jumped into the middle of the function, so the stack frame that the
  # prologue (push rbp; mov rbp, rsp; sub rsp, 0x10) would have built does not
  # exist. We reconstruct just enough of it: take the current rsp as our frame
  # base (rbp), then reserve the frame by lowering rsp the same 0x10 the prologue
  # did. After this, the frame looks like (higher addresses on top):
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
  # Both locals are 4 bytes and sit adjacent at the top of the frame — which is
  # why you write them directly (below) rather than pushing word-sized values.
  initial_state.regs.rbp = initial_state.regs.rsp
  initial_state.regs.rsp = initial_state.regs.rsp - 0x10

  # Each input is a 32-bit uint (scanf("%u")). Create one bitvector per input.
  # (angr 10 can actually drive scanf("%u %u") on its own — but the point of this
  # level is to reconstruct the frame and place the symbols yourself.)
  # (!)
  password0 = claripy.BVS('password0', ???)
  ...

  # Place each symbol where scanf would have written it. On x86 you could push
  # the values, because a push is 4 bytes = one uint. On x86-64 a push is 8 bytes,
  # and the two uints are packed 4 bytes apart (rbp-0x4, rbp-0x8) — a push would
  # be the wrong size and overwrite the neighbour. So write them DIRECTLY to their
  # stack slots with memory.store instead.
  #
  #   initial_state.memory.store(address, bitvector,
  #                              endness=project.arch.memory_endness)
  #
  # The endness argument matters: x86-64 is little-endian, and without it the
  # bytes go in reversed. Figure out which local holds which input from the
  # disassembly above, and store each symbol at the right rbp-offset.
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

    # Format the solutions as scanf("%u %u") expects (decimal, correct order).
    solution = ???
    print(solution)
  else:
    raise Exception('Could not find the solution')

if __name__ == '__main__':
  main(sys.argv)
