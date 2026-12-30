# policy/scripts/ -- vendored foothold scripts

`rofired/agents/tools/foothold_tool.py`'s `linpeas`/`winpeas` templates
upload and run exactly ONE fixed, operator-vendored file each:

- `linpeas.sh` -- the real [PEASS-ng](https://github.com/peass-ng/PEASS-ng)
  release's LinPEAS script, run against metasploitable2.
- `winpeas.exe` -- the same project's WinPEAS binary, run against
  goad_mini's Windows host (which must have OpenSSH Server enabled --
  see foothold_tool.py's module docstring).

Neither file ships with this project: PEASS-ng's license and distribution
are upstream's to control, not this codebase's. Before the `foothold` tool's
templates can run at all, the operator fetches the current release of each
from PEASS-ng's own GitHub releases and places it here, under exactly these
two names (or sets `ROFIRED_LINPEAS_PATH` / `ROFIRED_WINPEAS_PATH` to point
elsewhere). `foothold_tool.py` refuses with a clear error, naming this
requirement, if the expected file is missing -- it never generates, writes,
or guesses at a substitute.

This directory is intentionally empty in version control (aside from this
file) for the same reason.
