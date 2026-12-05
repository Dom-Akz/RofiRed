"""Tool wrappers. Every function here that touches a target goes through
ArsenalTemplate validation and subprocess.run with an explicit argv list
(never shell=True, never string-built commands) -- see base.py.
"""
