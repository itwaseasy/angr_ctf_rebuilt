import angr
import sys

def main(argv):
  path_to_binary = argv[1]
  project = angr.Project(path_to_binary)

  initial_state = project.factory.entry_state(
    add_options = { angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
                    angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS}
  )

  project.hook(0x00403DE0, angr.SIM_PROCEDURES['glibc']['__libc_start_main']())
  project.hook(0x004049F0, angr.SIM_PROCEDURES['libc']['printf']())
  project.hook(0x00404920, angr.SIM_PROCEDURES['libc']['scanf']())
  project.hook(0x00413410, angr.SIM_PROCEDURES['libc']['puts']())
  project.hook(0x00404740, angr.SIM_PROCEDURES['libc']['exit']())
  project.hook(0x0041FF70, angr.SIM_PROCEDURES['libc']['strcmp']())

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
    print(solution_state.posix.dumps(sys.stdin.fileno()).decode())
  else:
    raise Exception('Could not find the solution')

if __name__ == '__main__':
  main(sys.argv)
