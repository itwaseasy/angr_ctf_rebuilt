# This level turns a buffer overflow into an arbitrary read. A struct puts a
# 16-byte buffer right before a `char* to_print`, and scanf("%20s") writes 4
# bytes past the buffer into that pointer, so the user controls where puts()
# reads from. The exploit points to_print at the "Good Job." string. You'll
# check a call's argument during exploration (here, the one for puts) and
# constrain it to a target address, and keep the scanf symbols in
# state.globals to read the answer back.
#
# This is the x64 build: the argument of puts is in a register (System V AMD64),
# rdi. The x86 build reads it from the stack, see scaffold15_x86.py.
#
# This binary takes both an integer and a string as a parameter. A certain
# integer input causes the program to reach a buffer overflow with which we can
# read a string from an arbitrary memory location. Our goal is to use Angr to
# search the program for this buffer overflow and then automatically generate
# an exploit to read the string "Good Job."
#
# What is the point of reading the string "Good Job."?
# This CTF attempts to replicate a simplified version of a possible vulnerability
# where a user can exploit the program to print a secret, such as a password or
# a private key. In order to keep consistency with the other challenges and to
# simplify the challenge, the goal of this program will be to print "Good Job."
# instead.
#
# The general strategy for crafting this script will be to:
# 1) Search for calls of the 'puts' function, which will eventually be exploited
#    to print out "Good Job."
# 2) Determine if the first parameter of 'puts', a pointer to the string to be
#    printed, can be controlled by the user to be set to the location of the
#    "Good Job." string.
# 3) Solve for the input that prints "Good Job."
#
# Note: The script is structured to implement step #2 before #1.

# Some of the source code for this challenge:
#
# #include <stdio.h>
# #include <stdlib.h>
# #include <string.h>
# #include <stdint.h>
#
# char* try_again = "Try again.";
# // Pinned to an address made of uppercase ASCII bytes. main never refers to it.
# const char good_job[] = "Good Job.";
# uint32_t key;
#
# struct overflow_me {
#   char buffer[16];
#   char* to_print;
# };
#
# int main(int argc, char* argv[]) {
#   struct overflow_me locals;
#   locals.to_print = try_again;
#
#   printf("Enter the password: ");
#   scanf("%u %20s", &key, locals.buffer);
#
#   switch (key) {
#     case ?:
#       puts(try_again);
#       break;
#
#     case ?:
#       // Our goal is to trick this call to puts into printing the "secret"
#       // string (which happens, in our case, to be "Good Job."), by overflowing
#       // locals.buffer into locals.to_print above.
#       puts(locals.to_print);
#       break;
#
#     default:
#       puts(try_again);
#       break;
#   }
#
#   return 0;
# }

import angr
# angr 10 has no separate claripy package, it's vendored. Import it from angr.
from angr import claripy
import sys

def main(argv):
  path_to_binary = argv[1]
  project = angr.Project(path_to_binary)

  # You can either use a blank state or an entry state; just make sure to start
  # at the beginning of the program.
  # (!)
  initial_state = ???

  # Again, scanf needs to be replaced. Here we replace it so we can limit the
  # string to characters you can type and keep its symbols. (angr 10's built-in
  # scanf can handle "%u %20s" by itself, but replacing it is the lesson, as in
  # level 11.)
  class ReplacementScanf(angr.SimProcedure):
    # Hint: scanf("%u %20s")
    def run(self, format_string, ???, ???):
      # %u
      scanf0 = claripy.BVS('scanf0', ???)

      # %20s
      scanf1 = claripy.BVS('scanf1', ???)

      # The bitvector.chop(bits=n) function splits the bitvector into a Python
      # list containing the bitvector in segments of n bits each. In this case,
      # we are splitting them into segments of 8 bits (one byte.)
      for char in scanf1.chop(bits=8):
        # Ensure that each character in the string is printable. An interesting
        # experiment, once you have a working solution, would be to run the code
        # without constraining the characters to the printable range of ASCII.
        # Even though the solution will technically work without this, it's more
        # difficult to enter in a solution that contains characters you can't
        # copy, paste, or type into your terminal or the web form that checks
        # your solution.
        # Leave out the space (0x20), though. It's printable, but %s stops reading
        # at whitespace, so an answer with spaces fails on the real binary. And angr
        # does pick spaces if you let it.
        # (!)
        self.state.add_constraints(char >= ???, char <= ???)

      # Warning: Endianness only applies to integers. If you store a string in
      # memory and treat it as a little-endian integer, it will be backwards.
      scanf0_address = ???
      self.state.memory.store(scanf0_address, scanf0, endness=project.arch.memory_endness)
      ...

      self.state.globals['solution0'] = ???
      ...

  scanf_symbol = ???  # :string
  project.hook_symbol(scanf_symbol, ReplacementScanf())

  # We will call this whenever puts is called. The goal of this function is to
  # determine if the pointer passed to puts is controllable by the user, such
  # that we can rewrite it to point to the string "Good Job."
  def check_puts(state):
    # Recall that puts takes one parameter, a pointer to the string it will
    # print. If we read that pointer, we can analyse it to determine if it can be
    # controlled by the user input in order to point it to the location of the
    # "Good Job." string.
    #
    # Treat the implementation of this function as if puts was just called.
    # On x86-64, the System V calling convention passes the first integer or
    # pointer argument in rdi, not on the stack like 32-bit cdecl. So the
    # parameter of puts is just the current value of rdi, and you read it from
    # state.regs.
    # Hint: state.regs.<name> gives a register as a bitvector (see level 03).
    # (!)
    puts_parameter = state.regs.???

    # The following function takes a bitvector as a parameter and checks if it
    # can take on more than one value. While this does not necessarily tell us we
    # have found an exploitable state, it is a strong indication that the
    # bitvector we checked may be controllable by the user.
    # Use it to determine if the pointer passed to puts is symbolic.
    # (!)
    if state.solver.symbolic(???):
      # Determine the location of the "Good Job." string. We want to print it
      # out, and we will do so by attempting to constrain the puts parameter to
      # equal it. Hint: use 'objdump -s <binary>' to look for the string's
      # address.
      # (!)
      good_job_string_address = ??? # :integer, probably hexadecimal

      # Create an expression that will test if puts_parameter equals
      # good_job_string_address. If we add this as a constraint to our solver,
      # it will try and find an input to make this expression true. Take a look
      # at level 08 to remind yourself of the syntax of this.
      # (!)
      is_vulnerable_expression = ??? # :boolean bitvector expression

      # Finally, we test if we can satisfy the constraints of the state.
      if state.satisfiable(extra_constraints=(is_vulnerable_expression,)):
        # Before we return, let's add the constraint to the solver for real,
        # instead of just querying whether the constraint _could_ be added.
        state.add_constraints(is_vulnerable_expression)
        return True
      else:
        return False
    else: # not state.solver.symbolic(???)
      return False

  simulation = project.factory.simgr(initial_state)

  # In order to determine if we have found a vulnerable call to 'puts', we need
  # to run the function check_puts (defined above) whenever we reach a 'puts'
  # call. To do this, we will look for the place where the instruction pointer,
  # state.addr, is equal to the beginning of the puts function.
  def is_successful(state):
    # We are looking for puts. Check that the address is at the (very) beginning
    # of the puts function. Warning: check for the very beginning of puts. Once
    # the function body runs, it may clobber rdi, and then the argument you read
    # above would no longer be the pointer the caller passed.
    # (!)
    puts_address = ???
    if state.addr == puts_address:
      # Return True if we determine this call to puts is exploitable.
      return check_puts(state)
    else:
      # We have not yet found a call to puts; we should continue!
      return False

  simulation.explore(find=is_successful)

  if simulation.found:
    solution_state = simulation.found[0]

    solution = ???
    print(solution)
  else:
    raise Exception('Could not find the solution')

if __name__ == '__main__':
  main(sys.argv)
