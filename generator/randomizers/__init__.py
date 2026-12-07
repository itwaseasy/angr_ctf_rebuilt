"""Seeded generators for the C templates.

`levels.py` uses them as `randomizers.<name>`. The shared helpers are in common.py.
Each level with its own generation logic gets a module named lvl<NN>_<concept>.py
(NN matches the level folder), imported here. Levels 00, 13 and 14 have no module
of their own, they use the shared `secret` helper directly. To add a level, add an
lvl<NN>_*.py module, import it below and add its name to __all__.
"""
from .common import secret
from .lvl01_avoid import avoid
from .lvl02_find_condition import find_condition
from .lvl03_symbolic_registers import symbolic_registers
from .lvl04_symbolic_stack import symbolic_stack
from .lvl05_symbolic_memory import symbolic_memory
from .lvl06_symbolic_dynamic_memory import symbolic_dynamic_memory
from .lvl07_symbolic_file import symbolic_file
from .lvl08_constraints import constraints
from .lvl09_hooks import hooks
from .lvl10_simprocedures import simprocedures
from .lvl11_sim_scanf import sim_scanf
from .lvl12_veritesting import veritesting
from .lvl12_1_manual_merge import manual_merge
from .lvl15_arbitrary_read import arbitrary_read
from .lvl16_arbitrary_write import arbitrary_write
from .lvl17_arbitrary_jump import arbitrary_jump

__all__ = [
    "secret",
    "avoid",
    "find_condition",
    "symbolic_registers",
    "symbolic_stack",
    "symbolic_memory",
    "symbolic_dynamic_memory",
    "symbolic_file",
    "constraints",
    "hooks",
    "simprocedures",
    "sim_scanf",
    "veritesting",
    "manual_merge",
    "arbitrary_read",
    "arbitrary_write",
    "arbitrary_jump",
]
