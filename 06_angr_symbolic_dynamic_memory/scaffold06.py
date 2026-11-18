# Teaches: handling heap (malloc'd) buffers by FAKING THE HEAP. Because you start
# after malloc, the allocated buffers don't exist in your run — so you redirect
# each global POINTER at a scratch address you choose, then store your symbol at
# that address. Two writes per input: overwrite the pointer, then write the symbol
# where it now points. New wrinkle over level 05: the extra indirection, and that
# pointer stores are pointer-sized and need endness=project.arch.memory_endness.
#
# The program malloc()s two 9-byte buffers, reads two 8-char strings into them with
# scanf("%8s %8s"), transforms each character, and compares to two fixed targets.
# As in level 05 you *could* run from the entry point and let angr drive both the
# scanf and the allocator — but the skill here is supplying the heap data yourself
# when the real allocation never happened in your run.
#
# Like level 05 this is arch-independent at the technique level; only the pointer
# WIDTH and the global addresses differ between the x86 and x86-64 binaries.

import angr
# angr 10 has no separate claripy package; it's vendored. Import it from angr.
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

  # The binary is calling scanf("%8s %8s").
  # (!)
  password0 = claripy.BVS('password0', ???)
  ...

  # Instead of telling the binary to write to the address of the memory
  # allocated with malloc, we can simply fake an address to any unused block of
  # memory and overwrite the pointer to the data. This overwrites the pointer
  # stored at pointer_to_malloc_memory_address0 so it points at fake_heap_address.
  # Be aware, there is more than one pointer! Analyze the binary to determine
  # global location of each pointer.
  # Note: by default, Angr stores integers in memory as big-endian. To
  # specify to use the endianness of your architecture, use the parameter
  # endness=project.arch.memory_endness. On x86, this is little-endian.
  # The fake address you write here is a POINTER, so size it to the arch's pointer
  # width (4 bytes on x86, 8 on x86-64 -- project.arch.bytes), not 8 like the
  # 8-char passwords above.
  # (!)
  fake_heap_address0 = ???
  pointer_to_malloc_memory_address0 = ???
  initial_state.memory.store(pointer_to_malloc_memory_address0, fake_heap_address0, endness=project.arch.memory_endness)
  ...

  # Store our symbolic values at our fake_heap_address. Look at the binary to
  # determine the offsets from the fake_heap_address where scanf writes.
  # (!)
  initial_state.memory.store(fake_heap_address0, password0)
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

    solution0 = solution_state.solver.eval(password0,cast_to=bytes).decode()
    ...
    solution = ???

    print(solution)
  else:
    raise Exception('Could not find the solution')

if __name__ == '__main__':
  main(sys.argv)
