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

  def check_strncpy(state):
    strncpy_dest = state.memory.load(
      state.regs.esp + project.arch.bytes,
      project.arch.bytes,
      endness=project.arch.memory_endness)

    strncpy_src = state.memory.load(
      state.regs.esp + 2 * project.arch.bytes,
      project.arch.bytes,
      endness=project.arch.memory_endness)

    strncpy_len = state.memory.load(
      state.regs.esp + 3 * project.arch.bytes,
      project.arch.bytes,
      endness=project.arch.memory_endness)

    src_contents = state.memory.load(strncpy_src, strncpy_len)

    if state.solver.symbolic(src_contents) and state.solver.symbolic(strncpy_dest):
      password_string = 'XTUXBCQL'
      buffer_address = 0x42455446

      does_src_hold_password = src_contents[-1:-64] == password_string
      does_dest_equal_buffer_address = strncpy_dest == buffer_address

      if state.satisfiable(extra_constraints=(does_src_hold_password, does_dest_equal_buffer_address)):
        state.add_constraints(does_src_hold_password, does_dest_equal_buffer_address)
        return True
      else:
        return False
    else:
      return False

  simulation = project.factory.simgr(initial_state)

  def is_successful(state):
    strncpy_address = 0x08049070
    if state.addr == strncpy_address:
      return check_strncpy(state)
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
