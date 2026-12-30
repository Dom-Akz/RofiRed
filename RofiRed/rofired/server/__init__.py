"""Web dashboard backend: a FastAPI app (app.py) that lets an operator fire
up a mission from a browser instead of rofired/agents/cli.py's terminal
loop, answer its N2 approval prompts there, and browse findings/logs/
results/graphs across every mission the Store has ever recorded.

See app.py's module docstring and README_AGENTS.md's "Dashboard" section
for how this is wired together and what it deliberately does not change
about the underlying guardrails/graph.
"""
