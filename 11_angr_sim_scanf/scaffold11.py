# Teaches: writing your own SimProcedure to stand in for a libc function, and
# carrying the recovered symbolic values out of the hook. New tools: minting your
# own claripy.BVS inside run() for each field, memory.store with
# endness=project.arch.memory_endness to write them where the pointer args point,
# and self.state.globals to stash bitvectors for retrieval from the found state.
# Arch-independent technique; the scanf symbol is per-binary (find it by
# disassembling).
#
# The program reads two numbers with scanf("%u %u", ...) and compares them to a
# transformed secret. The original challenge needed a replacement because older
# angr couldn't bind multiple conversions from one scanf -- angr 10's built-in
# scanf handles "%u %u" fine, so you *could* just run from the entry point and let
# it drive the input. The skill this level teaches is the replacement itself:
# writing a SimProcedure for a function when the built-in model isn't enough, which
# is the tool you reach for elsewhere.

import angr
# angr 10 has no separate claripy package; it's vendored. Import it from angr.
from angr import claripy
import sys

def main(argv):
  path_to_binary = argv[1]
  project = angr.Project(path_to_binary)

  initial_state = project.factory.entry_state(
    add_options = { angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
                    angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS}
  )

  class ReplacementScanf(angr.SimProcedure):
    # Finish the parameters to the scanf function. Hint: 'scanf("%u %u", ...)'.
    # (!)
    def run(self, format_string, scanf0_address, ...):
      # Hint: scanf0_address is passed as a parameter, isn't it?
      scanf0 = claripy.BVS('scanf0', ???)
      ...

      # The scanf function writes user input to the buffers to which the
      # parameters point.
      self.state.memory.store(scanf0_address, scanf0, endness=project.arch.memory_endness)
      ...

      # Now, we want to 'set aside' references to our symbolic values in the
      # globals plugin included by default with a state. You will need to
      # store multiple bitvectors. You can either use a list, tuple, or multiple
      # keys to reference the different bitvectors.
      # (!)
      self.state.globals['solution0'] = ???
      ...

  scanf_symbol = ???
  project.hook_symbol(scanf_symbol, ReplacementScanf())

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

    # Grab whatever you set aside in the globals dict.
    stored_solutions0 = solution_state.globals['solution0']
    ...
    solution = ???

    print(solution)
  else:
    raise Exception('Could not find the solution')

if __name__ == '__main__':
  main(sys.argv)
