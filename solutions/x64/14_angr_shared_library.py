import angr
from angr import claripy
import sys

def main(argv):
  path_to_binary = argv[1]

  base = 0x00400000
  password_size = 8

  project = angr.Project(path_to_binary, load_options={
    'main_opts' : {
      'base_addr' : base
    }
  })

  buffer_addr = (project.loader.max_addr + 0x100000 - 1) & ~(0x100000 - 1)

  buffer_pointer = claripy.BVV(buffer_addr, project.arch.bits)
  buffer_size = claripy.BVV(password_size, project.arch.sizeof['int'])

  validate_function_address = base + 0x11DD
  initial_state = project.factory.call_state(
                    validate_function_address,
                    buffer_pointer,
                    buffer_size,
                    prototype="int validate(char *buffer, int length);",
                    add_options={angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
                                 angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS}
  )

  password = claripy.BVS('password', password_size*8)
  initial_state.memory.store(buffer_pointer , password)

  simulation = project.factory.simgr(initial_state)

  check_constraint_address = base + 0x128B
  simulation.explore(find=check_constraint_address)

  if simulation.found:
    solution_state = simulation.found[0]

    solution_state.add_constraints(solution_state.regs.eax == 1)
    solution = solution_state.solver.eval(password, cast_to=bytes).decode()
    print(solution)
  else:
    raise Exception('Could not find the solution')

if __name__ == '__main__':
  main(sys.argv)
