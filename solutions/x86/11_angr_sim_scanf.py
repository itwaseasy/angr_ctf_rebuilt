import angr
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
    def run(self, format_string, buffer0_address, buffer1_address):
      buffer0 = claripy.BVS('buffer0', 4*8)
      buffer1 = claripy.BVS('buffer1', 4*8)

      self.state.memory.store(buffer0_address, buffer0, endness=project.arch.memory_endness)
      self.state.memory.store(buffer1_address, buffer1, endness=project.arch.memory_endness)

      self.state.globals['solution0'] = buffer0
      self.state.globals['solution1'] = buffer1

      return 2

  scanf_symbol = '__isoc99_scanf'
  project.hook_symbol(scanf_symbol, ReplacementScanf(), replace=True)

  simulation = project.factory.simgr(initial_state)

  def is_successful(state):
    stdout_output = state.posix.dumps(sys.stdout.fileno())
    return b'Good Job' in stdout_output

  def should_abort(state):
    stdout_output = state.posix.dumps(sys.stdout.fileno())
    return b'Try again' in stdout_output

  simulation.explore(find=is_successful, avoid=should_abort)

  if simulation.found:
    solution_state = simulation.found[0]

    stored_solution0 = solution_state.globals['solution0']
    stored_solution1 = solution_state.globals['solution1']

    solution0 = solution_state.solver.eval(stored_solution0)
    solution1 = solution_state.solver.eval(stored_solution1)

    print(solution0, solution1)
  else:
    raise Exception('Could not find the solution')

if __name__ == '__main__':
  main(sys.argv)
