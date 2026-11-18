import angr
import sys

def main(argv):
  path_to_binary = argv[1]
  project = angr.Project(path_to_binary)

  initial_state = project.factory.entry_state(
          add_options = {
              angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
              angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS
              }
          )

  initial_state.libc.buf_symbolic_bytes = 100

  simulation = project.factory.simgr(
    initial_state,
    save_unconstrained=True,
    stashes={
      'active' : [initial_state],
      'unconstrained' : [],
      'found' : [],
      'not_needed' : []
    }
  )

  def has_found_solution():
    return simulation.found

  def has_unconstrained_to_check():
    return simulation.unconstrained

  def has_active():
    return simulation.active

  while (has_active() or has_unconstrained_to_check()) and (not has_found_solution()):
    for _unconstrained_state in simulation.unconstrained:
      simulation.move('unconstrained', 'found')

    simulation.step()

  if simulation.found:
    solution_state = simulation.found[0]

    solution_state.add_constraints(solution_state.regs.rip == 0x44535747)

    typed_length = 0x34
    packet = solution_state.posix.stdin.content[0][0]
    for i, byte in enumerate(packet.chop(bits=8)):
      if i < typed_length:
        solution_state.add_constraints(byte >= b'A', byte <= b'Z')

    print(solution_state.posix.dumps(0)[:typed_length].decode())
  else:
    raise Exception('Could not find the solution')

if __name__ == '__main__':
  main(sys.argv)
