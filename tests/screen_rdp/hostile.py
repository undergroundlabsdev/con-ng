# SPDX-License-Identifier: GPL-2.0-only
"""A hostile Windows in con-ng's page: ../screen_vnc/hostile.py with the RDP server beside this file."""
import os
import runpy

os.environ["KIND"] = "rdp"
runpy.run_path(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../screen_vnc/hostile.py"), run_name="__main__")
