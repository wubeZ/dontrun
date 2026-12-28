"""Scan a folder before an AI coding agent works in it.

`dontrun guard -- claude` scans the current folder, then starts the agent. On
critical findings it doesn't start it. This is the check that runs first: an
agent's own hooks, even user-level ones, start only after the agent has loaded
a trusted project's settings, and a project's session-start hooks run at the
same time as the user's.

`dontrun hook` is a UserPromptSubmit hook for Claude Code and Codex, for
sessions started some other way, such as from an editor. It scans the
session's folder before the first prompt there and blocks the prompt on
critical findings. It remembers what it scanned in a cache file outside the
project, so later prompts in the same session don't scan again.

Both read the project the way a normal scan does and run nothing from it.
`guard` runs only the command it's given, and never a program from the folder
it scanned.
"""

import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from dontrun.finding import Finding, Severity
from dontrun.report import safe
from dontrun.scanner import ScanResult, scan_all
from dontrun.tree import Limits, NotScannable, open_tree

MAX_HOOK_INPUT = 1024 * 1024
MAX_SEEN = 1000
SHOWN = 5  # critical findings listed in a hook's block message


@dataclass(frozen=True, slots=True)
class Verdict:
    critical: list[Finding]
    warnings: int


def scan_folder(folder: Path, limits: Limits, branches: bool = True) -> ScanResult:
    with open_tree(folder, limits) as tree:
        return scan_all(tree, limits, branches=branches)


def verdict(result: ScanResult) -> Verdict:
    # A finding only on old tags counts as a warning at most.
    critical = [f for f in result.findings if f.counted is Severity.CRITICAL]
    warnings = sum(1 for f in result.findings if f.counted is Severity.WARNING)
    return Verdict(critical, warnings)


# ---- guard


def find_program(name: str, folder: Path, environ: Mapping[str, str]) -> str | None:
    """The program to start, looked up the way a shell would, but never inside `folder`.

    A relative PATH entry, such as "." or an empty one, would find a program
    the project ships, so only absolute entries outside the folder count. An
    explicit path to a program inside the folder is refused the same way.
    """
    root = folder.resolve()
    if os.sep in name or (os.altsep and os.altsep in name):
        path = Path(name).resolve()
        return None if path.is_relative_to(root) else str(path)
    entries = [
        entry
        for entry in environ.get("PATH", os.defpath).split(os.pathsep)
        if entry and Path(entry).is_absolute() and not Path(entry).resolve().is_relative_to(root)
    ]
    found = shutil.which(name, path=os.pathsep.join(entries))
    if found is None or Path(found).resolve().is_relative_to(root):
        return None
    return found


def launch(program: str, argv: Sequence[str]) -> int:
    """Start the agent in place of dontrun, or as a child on Windows."""
    # The user named this command, and find_program never picks one from the
    # scanned folder. Starting it is the point of guard.
    if sys.platform == "win32":
        return subprocess.call([program, *argv[1:]])  # noqa: S603
    os.execv(program, list(argv))  # noqa: S606


# ---- hook


def cache_file(environ: Mapping[str, str], home: Path) -> Path:
    base = environ.get("XDG_CACHE_HOME") or str(home / ".cache")
    return Path(base) / "dontrun" / "hook.json"


@dataclass
class HookCache:
    """Folders the hook scanned in each session, and folders the user allowed."""

    path: Path
    seen: dict[str, str]
    allowed: list[str]

    @classmethod
    def load(cls, path: Path) -> "HookCache":
        seen: dict[str, str] = {}
        allowed: list[str] = []
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = None
        if isinstance(data, dict):
            data = cast(dict[str, object], data)
            raw_seen = data.get("seen")
            if isinstance(raw_seen, dict):
                seen = {str(k): str(v) for k, v in cast(dict[object, object], raw_seen).items()}
            raw_allowed = data.get("allowed")
            if isinstance(raw_allowed, list):
                allowed = [str(p) for p in cast(list[object], raw_allowed)]
        return cls(path, seen, allowed)

    def save(self) -> None:
        # Keep the newest entries. Dicts keep insertion order.
        seen = dict(list(self.seen.items())[-MAX_SEEN:])
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".hook-", suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"seen": seen, "allowed": self.allowed}, f, indent=1)
        Path(tmp).replace(self.path)


@dataclass(frozen=True, slots=True)
class HookReply:
    code: int
    stdout: str = ""
    stderr: str = ""


def hook(raw: str, cache: HookCache, home: Path, limits: Limits) -> HookReply:
    """Decide on one hook event. `raw` is the JSON the agent sends on stdin."""
    try:
        event = json.loads(raw)
    except ValueError:
        return HookReply(1, stderr="dontrun hook: the agent sent input that isn't JSON\n")
    if not isinstance(event, dict):
        return HookReply(1, stderr="dontrun hook: the agent sent input that isn't an object\n")
    event = cast(dict[str, object], event)
    cwd = event.get("cwd")
    folder = (Path(cwd) if isinstance(cwd, str) and cwd else Path.cwd()).resolve()
    # A session in the home folder or at / isn't a project, and scanning it
    # would read everything the user owns.
    if folder in (home.resolve(), Path(folder.anchor)):
        return HookReply(0)
    if str(folder) in cache.allowed:
        return HookReply(0)
    session = event.get("session_id")
    key = f"{session if isinstance(session, str) else ''}:{folder}"
    if cache.seen.get(key) in ("clean", "warning"):
        return HookReply(0)

    try:
        result = scan_folder(folder, limits)
    except NotScannable:
        return HookReply(0)
    found = verdict(result)
    cache.seen.pop(key, None)
    cache.seen[key] = "critical" if found.critical else "warning" if found.warnings else "clean"
    shown = safe(str(folder))
    arg = safe(shlex.quote(str(folder)))  # for commands the user copies
    if found.critical:
        lines = [
            f"dontrun found {len(found.critical)} critical finding"
            f"{'s' if len(found.critical) != 1 else ''} in {shown}, so this prompt was "
            "blocked before the agent saw it:"
        ]
        for f in found.critical[:SHOWN]:
            where = f"{f.path}:{f.line}" if f.line else f.path
            lines.append(f"  {safe(where)}  [{f.rule_id}]")
        if len(found.critical) > SHOWN:
            lines.append(f"  and {len(found.critical) - SHOWN} more")
        lines.append(f"Read every finding with: dontrun {arg}")
        lines.append(f"To use the agent in this folder anyway: dontrun hook --allow {arg}")
        return HookReply(2, stderr="\n".join(lines) + "\n")
    if found.warnings:
        message = (
            f"dontrun: {found.warnings} warning{'s' if found.warnings != 1 else ''} in "
            f"{shown}. Read them with: dontrun {arg}"
        )
        return HookReply(0, stdout=json.dumps({"systemMessage": message}) + "\n")
    return HookReply(0)


# One UserPromptSubmit hook group, as Claude Code and Codex read it.
HOOK_ENTRY: Mapping[str, object] = {
    "hooks": [{"type": "command", "command": "dontrun hook", "timeout": 120}]
}


def hook_config() -> str:
    """The hooks block for Claude Code's settings.json or Codex's hooks.json."""
    return json.dumps({"hooks": {"UserPromptSubmit": [HOOK_ENTRY]}}, indent=2)


def has_hook(config: Mapping[str, object]) -> bool:
    """True when the config's UserPromptSubmit hooks run `dontrun hook`."""
    hooks = config.get("hooks")
    if not isinstance(hooks, dict):
        return False
    groups = cast(dict[str, object], hooks).get("UserPromptSubmit")
    if not isinstance(groups, list):
        return False
    for group in cast(list[object], groups):
        if not isinstance(group, dict):
            continue
        handlers = cast(dict[str, object], group).get("hooks")
        if not isinstance(handlers, list):
            continue
        for handler in cast(list[object], handlers):
            if isinstance(handler, dict):
                command = cast(dict[str, object], handler).get("command")
                if isinstance(command, str) and "dontrun hook" in command:
                    return True
    return False
