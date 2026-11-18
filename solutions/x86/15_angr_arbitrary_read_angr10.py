import angr
import sys

def main(argv):
  path_to_binary = argv[1]
  project = angr.Project(path_to_binary)

  initial_state = project.factory.entry_state(
    add_options = { angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
                    angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS}
  )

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

    for data, _size in solution_state.posix.stdin.content:
      for byte in data.chop(8):
        solution_state.add_constraints(byte >= 0x20, byte <= 0x7e)

    print(solution_state.posix.dumps(sys.stdin.fileno()).decode())
  else:
    raise Exception('Could not find the solution')

if __name__ == '__main__':
  main(sys.argv)
