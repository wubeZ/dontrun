"""Run dontrun from the action's own checkout, for action.yml.

action.yml starts this with `python -I`, so neither the current folder nor
any PYTHON* variable changes what gets imported. The pull request's files
can't stand in for dontrun or dulwich. This file's own folder and the
action's `src` folder are the only paths added.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from dontrun.cli import main

main()
