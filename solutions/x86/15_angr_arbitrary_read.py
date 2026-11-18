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
    def run(self, format_string, key_address, buffer_address):
      key_value = claripy.BVS('key', project.arch.sizeof['int'])
      buffer_value = claripy.BVS('buffer', 8*20)

      for char in buffer_value.chop(bits=8):
        self.state.add_constraints(char > 0x20, char <= 0x7e)

      self.state.memory.store(key_address, key_value, endness=project.arch.memory_endness)
      self.state.memory.store(buffer_address, buffer_value)

      self.state.globals['key'] = key_value
      self.state.globals['buffer'] = buffer_value

  scanf_symbol = '__isoc99_scanf'
  project.hook_symbol(scanf_symbol, ReplacementScanf(), replace=True)

  def check_puts(state):

    puts_parameter = state.memory.load(
      state.regs.esp + project.arch.bytes,
      project.arch.bytes,
      endness=project.arch.memory_endness)

    if state.solver.symbolic(puts_parameter):
      good_job_string_address = 0x534F4D4A

      is_vulnerable_expression = puts_parameter == good_job_string_address

      if state.satisfiable(extra_constraints=(is_vulnerable_expression,)):
        state.add_constraints(is_vulnerable_expression)
        return True
      else:
        return False
    else:
      return False

  simulation = project.factory.simgr(initial_state)

  def is_successful(state):
    puts_address = 0x08049050
    if state.addr == puts_address:
      return check_puts(state)
    else:
      return False

  simulation.explore(find=is_successful)

  if simulation.found:
    solution_state = simulation.found[0]

    key = solution_state.globals['key']
    buffer = solution_state.globals['buffer']
    solution = (f'{solution_state.solver.eval(key)} '
                f'{solution_state.solver.eval(buffer, cast_to=bytes).decode()}')

    print(solution)
  else:
    raise Exception('Could not find the solution')

if __name__ == '__main__':
  main(sys.argv)
