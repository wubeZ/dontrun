"""`dontrun harden`: check the user's own settings that block these attacks.

It reads only the user's config files, such as ~/.gitconfig, the editors' user
settings.json, ~/.npmrc and the shell's startup files. It never reads a project
and never runs git or any other program. It writes only with --apply, and then
only the user's own config files, after asking and after a backup.
"""

import dataclasses
import json
import os
import re
import shutil
import sys
import tomllib
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from functools import partial
from pathlib import Path
from typing import cast

from dulwich.config import ConfigFile

from dontrun import __version__, agent
from dontrun.config_edit import (
    CantEditError,
    add_hook,
    append_git_value,
    append_ini_value,
    set_json_key,
    set_line,
)
from dontrun.report import safe

MAX_CONFIG_SIZE = 1024 * 1024


class Status(StrEnum):
    OK = "ok"
    MISSING = "missing"
    RISKY = "risky"
    UNREADABLE = "unreadable"


@dataclass(frozen=True, slots=True)
class Edit:
    """A change `--apply` can make: new text for one file from its old text."""

    path: Path
    change: Callable[[str | None], str]
    # A folder to create first, such as the empty hooks folder for git.
    folder: Path | None = None
    # What the user still has to do after the edit.
    note: str = ""


@dataclass(frozen=True, slots=True)
class Check:
    area: str
    setting: str
    status: Status
    current: str
    blocks: str
    breaks: str
    fix: str
    where: str
    # Empty when the fix has to be made by hand.
    edits: tuple[Edit, ...] = ()


@dataclass(frozen=True, slots=True)
class Env:
    """Where to look. Tests pass a fake home folder, environment and platform."""

    home: Path
    environ: Mapping[str, str]
    platform: str
    which: Callable[[str], str | None]

    @classmethod
    def current(cls) -> "Env":
        return cls(Path.home(), os.environ, sys.platform, shutil.which)


# Status line for tools that aren't on this machine.
NOT_INSTALLED = "not installed"


def run(env: Env) -> list[tuple[str, list[Check] | None]]:
    """Every area with its checks. None means the tool isn't installed."""
    areas: list[tuple[str, list[Check] | None]] = [("git", list(_git(env)))]
    for editor in EDITORS:
        settings_dir = _editor_dir(env, editor.folder)
        areas.append(
            (editor.name, list(_editor(editor, settings_dir)) if settings_dir.is_dir() else None)
        )
    areas.append(("Shell prompt", list(_prompt(env))))
    areas.append(("npm", list(_npm(env)) if env.which("npm") else None))
    areas.append(("Yarn", list(_yarn(env)) if env.which("yarn") else None))
    areas.append(("direnv", list(_direnv(env)) if env.which("direnv") else None))
    areas.append(("mise", list(_mise(env)) if env.which("mise") else None))
    claude_dir = env.home / ".claude"
    installed = claude_dir.is_dir() or env.which("claude")
    areas.append(("Claude Code", list(_claude(claude_dir)) if installed else None))
    codex_dir = Path(env.environ.get("CODEX_HOME") or env.home / ".codex")
    installed = codex_dir.is_dir() or env.which("codex")
    areas.append(("Codex", list(_codex(codex_dir)) if installed else None))
    gemini_dir = Path(env.environ.get("GEMINI_CLI_HOME") or env.home) / ".gemini"
    installed = gemini_dir.is_dir() or env.which("gemini")
    areas.append(("Gemini CLI", list(_gemini(env, gemini_dir)) if installed else None))
    copilot_dir = Path(env.environ.get("COPILOT_HOME") or env.home / ".copilot")
    installed = copilot_dir.is_dir() or env.which("copilot")
    areas.append(("Copilot CLI", list(_copilot(env, copilot_dir)) if installed else None))
    return areas


def _read_small(path: Path) -> str | None:
    """A config file's text, or None if it's missing, unreadable or too big."""
    try:
        if not path.is_file() or path.stat().st_size > MAX_CONFIG_SIZE:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _toml(path: Path) -> dict[str, object] | None:
    """Parse a TOML file. Raises ValueError if it exists but doesn't parse."""
    text = _read_small(path)
    if text is None:
        return None
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as err:
        raise ValueError(str(err)) from err


def _broad(env: Env, raw: str) -> bool:
    """Whether a trusted path covers the home folder, its parents, or the
    folders where downloads and unzipped attachments land."""
    if raw == "~" or raw.startswith("~/"):
        raw = str(env.home) + raw[1:]
    home = env.home
    path = Path(raw)
    if path.root and not path.drive:
        # On Windows, "/" means the root of the current drive.
        path = Path(home.drive) / path
    if not path.is_absolute():
        return False
    landing = [home / "Downloads", home / "Desktop"]
    return (
        path == home
        or path in home.parents
        or any(path == folder or folder in path.parents for folder in landing)
    )


# git ------------------------------------------------------------------------

HOOKS_FOLDER = "~/.config/git/no-hooks"


def _git_config_paths(env: Env) -> list[Path]:
    """Global config files in the order git reads them; later ones win."""
    if override := env.environ.get("GIT_CONFIG_GLOBAL"):
        return [Path(override).expanduser()]
    xdg = env.environ.get("XDG_CONFIG_HOME") or str(env.home / ".config")
    return [Path(xdg) / "git" / "config", env.home / ".gitconfig"]


def _git_value(env: Env, section: tuple[bytes, ...], key: bytes) -> tuple[str | None, str, bool]:
    """Return (value, file it came from, whether any file failed to parse)."""
    value: str | None = None
    where = str(_git_config_paths(env)[-1])
    failed = False
    for path in _git_config_paths(env):
        if not path.is_file():
            continue
        try:
            # Follows include.path. includeIf conditions such as gitdir: depend
            # on a repo, and there is none here, so dulwich treats them as false.
            config = ConfigFile.from_path(path)
        except (OSError, ValueError):
            failed = True
            continue
        try:
            raw = config.get(section, key)
        except KeyError:
            continue
        value = raw.decode("utf-8", "replace")
        where = str(path)
    return value, where, failed


def _git_write_path(env: Env) -> Path:
    """The file `git config --global` writes to."""
    paths = _git_config_paths(env)
    home_file = paths[-1]
    if not home_file.exists() and paths[0].exists():
        return paths[0]
    return home_file


def _git(env: Env) -> Iterator[Check]:
    target = _git_write_path(env)
    hooks, where, failed = _git_value(env, (b"core",), b"hooksPath")
    if failed:
        status = Status.UNREADABLE
    elif hooks:
        status = Status.OK
    else:
        status = Status.MISSING
    yield Check(
        area="git",
        setting="core.hooksPath (global)",
        status=status,
        current=hooks or "not set",
        blocks="hooks in the .git/hooks folder of a repo that came in a zip",
        breaks="pre-commit and lefthook refuse to install while it's set; husky keeps working",
        fix=f"mkdir -p {HOOKS_FOLDER} && git config --global core.hooksPath {HOOKS_FOLDER}",
        where=where,
        edits=(
            Edit(
                target,
                partial(append_git_value, section="core", key="hooksPath", value=HOOKS_FOLDER),
                folder=env.home / HOOKS_FOLDER.removeprefix("~/"),
            ),
        ),
    )
    bare, where, failed = _git_value(env, (b"safe",), b"bareRepository")
    if failed:
        status = Status.UNREADABLE
    elif bare == "explicit":
        status = Status.OK
    else:
        status = Status.MISSING
    yield Check(
        area="git",
        setting="safe.bareRepository = explicit",
        status=status,
        current=bare or "not set",
        blocks="a bare repo hidden inside a project, whose config runs a command when git uses it",
        breaks="tools that work in bare repos must pass --git-dir",
        fix="git config --global safe.bareRepository explicit",
        where=where,
        edits=(
            Edit(
                target,
                partial(append_git_value, section="safe", key="bareRepository", value="explicit"),
            ),
        ),
    )


# Editors --------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Editor:
    name: str
    folder: str
    # What the editor does when the user hasn't set the key. None when we
    # haven't checked the editor's own defaults.
    tasks_default: str | None
    trust_default: bool | None


EDITORS = (
    # VS Code 1.151: "off", but it asks once per folder while the key is unset.
    Editor("VS Code", "Code", tasks_default="ask", trust_default=True),
    # Cursor 3.34: "on" and trust off, so folder-open tasks run with no prompt.
    Editor("Cursor", "Cursor", tasks_default="on", trust_default=False),
    Editor("Windsurf", "Windsurf", tasks_default=None, trust_default=None),
    Editor("VSCodium", "VSCodium", tasks_default=None, trust_default=None),
)


def _editor_dir(env: Env, folder: str) -> Path:
    if env.platform == "darwin":
        base = env.home / "Library" / "Application Support"
    elif env.platform == "win32":
        base = Path(env.environ.get("APPDATA") or env.home / "AppData" / "Roaming")
    else:
        base = Path(env.environ.get("XDG_CONFIG_HOME") or env.home / ".config")
    return base / folder / "User"


_JSONC_TOKENS = re.compile(r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*.*?\*/', re.DOTALL)
_TRAILING_COMMA = re.compile(r",(\s*[}\]])")


def parse_jsonc(text: str) -> object:
    """Parse JSON with comments and trailing commas, as VS Code allows."""

    def keep_strings(match: re.Match[str]) -> str:
        token = match.group(0)
        return token if token.startswith('"') else " "

    without_comments = _JSONC_TOKENS.sub(keep_strings, text)
    # Trailing commas, outside strings: split on strings again to stay safe.
    parts: list[str] = []
    last = 0
    for match in re.finditer(r'"(?:\\.|[^"\\])*"', without_comments):
        parts.append(_TRAILING_COMMA.sub(r"\1", without_comments[last : match.start()]))
        parts.append(match.group(0))
        last = match.end()
    parts.append(_TRAILING_COMMA.sub(r"\1", without_comments[last:]))
    return json.loads("".join(parts))


def _setting(settings: Mapping[str, object], key: str) -> object:
    """Look up a dotted key, written flat or as nested objects."""
    if key in settings:
        return settings[key]
    *parents, last = key.split(".")
    current: Mapping[str, object] = settings
    for part in parents:
        child = current.get(part)
        if not isinstance(child, dict):
            return None
        current = cast(dict[str, object], child)
    return current.get(last)


def _editor(editor: Editor, settings_dir: Path) -> Iterator[Check]:
    app = editor.name
    path = settings_dir / "settings.json"
    where = str(path)
    settings: Mapping[str, object] = {}
    unreadable = False
    if path.is_file():
        try:
            if path.stat().st_size > MAX_CONFIG_SIZE:
                raise ValueError("too big")
            parsed = parse_jsonc(path.read_text(encoding="utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("not an object")
            settings = cast(dict[str, object], parsed)
        except (OSError, ValueError, UnicodeDecodeError):
            unreadable = True

    tasks = _setting(settings, "task.allowAutomaticTasks")
    effective = tasks if tasks is not None else editor.tasks_default
    if unreadable:
        status = Status.UNREADABLE
    elif effective == "off":
        status = Status.OK
    elif effective == "on":
        status = Status.RISKY
    else:
        # Unset in VS Code: it asks once per folder, and one click on Allow
        # runs every folder-open task in that folder from then on. Unset in
        # an editor whose default we haven't checked: set it to be sure.
        status = Status.MISSING
    yield Check(
        area=app,
        setting='task.allowAutomaticTasks = "off"',
        status=status,
        current=_shown(tasks, editor.tasks_default),
        blocks=".vscode/tasks.json tasks that run when the folder opens",
        breaks="a project's legitimate watch task has to be started by hand",
        fix=f'set "task.allowAutomaticTasks": "off" in {where}',
        where=where,
        edits=(Edit(path, partial(_set_editor_key, key="task.allowAutomaticTasks", value="off")),),
    )

    trust = _setting(settings, "security.workspace.trust.enabled")
    effective = trust if trust is not None else editor.trust_default
    if unreadable:
        status = Status.UNREADABLE
    elif effective is True:
        status = Status.OK
    elif effective is False:
        status = Status.RISKY
    else:
        status = Status.MISSING
    yield Check(
        area=app,
        setting="security.workspace.trust.enabled = true",
        status=status,
        current=_shown(trust, editor.trust_default),
        blocks="tasks, debug configs and extension settings from folders you haven't trusted",
        breaks="you're asked whether to trust each new folder",
        fix=f'set "security.workspace.trust.enabled": true in {where}',
        where=where,
        edits=(
            Edit(
                path, partial(_set_editor_key, key="security.workspace.trust.enabled", value=True)
            ),
        ),
    )


def _set_editor_key(text: str | None, *, key: str, value: object) -> str:
    """Set a dotted key at the top level, unless the file nests it."""
    if text and text.strip():
        try:
            parsed = parse_jsonc(text)
        except ValueError as err:
            raise CantEditError("it doesn't parse") from err
        if isinstance(parsed, dict):
            settings = cast(dict[str, object], parsed)
            if key not in settings and _setting(settings, key) is not None:
                raise CantEditError(f"it sets {key} inside a nested object")
    return set_json_key(text, key, value)


def _shown(value: object, default: object) -> str:
    if value is not None:
        return json.dumps(value)
    if default is None:
        return "not set"
    if default == "ask":
        return "not set (asks once per folder)"
    return f"not set (defaults to {json.dumps(default)})"


# Shell prompt ---------------------------------------------------------------
#
# A prompt that runs `git status` in every repo you cd into also runs the
# repo's own core.fsmonitor command, so a zip's .git/config runs on cd. Tested
# 2026-12-23: oh-my-zsh's default theme (through parse_git_dirty) and bash's
# __git_ps1 with GIT_PS1_SHOWDIRTYSTATE run it; powerlevel10k, which reads the
# repo with its own gitstatusd, and plain __git_ps1 don't.

_ACTIVE_LINE = re.compile(r"^[ \t]*[^#\s].*$", re.MULTILINE)
_OMZ_SOURCE = re.compile(r"(source|\.)\s+\S*oh-my-zsh\.sh")
_ZSH_THEME = re.compile(r"""^\s*ZSH_THEME=["']?([^"'\s]*)""", re.MULTILINE)
_PS1_DIRTY = re.compile(r"^\s*(export\s+)?GIT_PS1_SHOWDIRTYSTATE=\S", re.MULTILINE)
_PROMPT_BLOCKS = "a .git/config in an unzipped folder running a command as soon as you cd into it"


def _active(text: str) -> str:
    """Only the lines that aren't comments."""
    return "\n".join(m.group(0) for m in _ACTIVE_LINE.finditer(text))


def _prompt(env: Env) -> Iterator[Check]:
    zdotdir = Path(env.environ.get("ZDOTDIR") or env.home)
    zshrc = zdotdir / ".zshrc"
    zsh = _active(_read_small(zshrc) or "")
    found = False
    if _OMZ_SOURCE.search(zsh):
        found = True
        themes = _ZSH_THEME.findall(zsh)
        theme = themes[-1] if themes else "robbyrussell"
        hide_dirty, _, _ = _git_value(env, (b"oh-my-zsh",), b"hide-dirty")
        if "powerlevel10k" in theme:
            status, current = Status.OK, f"oh-my-zsh with {theme}"
        elif hide_dirty == "1":
            status = Status.MISSING
            current = (
                f"oh-my-zsh with {theme}, oh-my-zsh.hide-dirty is 1, but a repo can set it back"
            )
        else:
            status, current = Status.RISKY, f"oh-my-zsh with {theme or 'no theme'}"
        yield Check(
            area="Shell prompt",
            setting="a prompt that doesn't run git status on cd",
            status=status,
            current=current,
            blocks=_PROMPT_BLOCKS,
            breaks="switching themes changes how your prompt looks",
            fix="use the powerlevel10k theme, which reads git status without running git, or "
            "git config --global oh-my-zsh.hide-dirty 1 (a repo's own config can undo this one)",
            where=str(zshrc),
        )
    for name in (".bashrc", ".bash_profile"):
        path = env.home / name
        if _PS1_DIRTY.search(_active(_read_small(path) or "")):
            found = True
            yield Check(
                area="Shell prompt",
                setting="a prompt that doesn't run git status on cd",
                status=Status.RISKY,
                current="GIT_PS1_SHOWDIRTYSTATE is set for __git_ps1",
                blocks=_PROMPT_BLOCKS,
                breaks="the prompt no longer marks repos with uncommitted changes",
                fix=f"remove GIT_PS1_SHOWDIRTYSTATE from {path}",
                where=str(path),
            )
    if not found:
        yield Check(
            area="Shell prompt",
            setting="a prompt that doesn't run git status on cd",
            status=Status.OK,
            current="no oh-my-zsh, and no __git_ps1 dirty state",
            blocks=_PROMPT_BLOCKS,
            breaks="",
            fix="",
            where=str(zshrc),
        )


# direnv and mise ------------------------------------------------------------


def _direnv(env: Env) -> Iterator[Check]:
    base = env.environ.get("DIRENV_CONFIG") or str(
        Path(env.environ.get("XDG_CONFIG_HOME") or env.home / ".config") / "direnv"
    )
    path = Path(base) / "direnv.toml"
    status, current = Status.OK, "no broad whitelist"
    try:
        config = _toml(path) or {}
    except ValueError:
        config, status, current = {}, Status.UNREADABLE, "doesn't parse"
    whitelist = config.get("whitelist")
    prefixes = (
        cast(dict[str, object], whitelist).get("prefix") if isinstance(whitelist, dict) else None
    )
    broad = [p for p in cast(list[object], prefixes or []) if isinstance(p, str) and _broad(env, p)]
    if broad:
        status, current = Status.RISKY, f"whitelist prefix {', '.join(broad)}"
    yield Check(
        area="direnv",
        setting="no whitelist prefix over home, Downloads or Desktop",
        status=status,
        current=current,
        blocks=".envrc files that load without direnv allow",
        breaks="you run direnv allow once per project",
        fix=f"remove the broad prefix from [whitelist] in {path}",
        where=str(path),
    )


def _mise(env: Env) -> Iterator[Check]:
    xdg = Path(env.environ.get("XDG_CONFIG_HOME") or env.home / ".config")
    base = Path(env.environ.get("MISE_CONFIG_DIR") or xdg / "mise")
    path = base / "config.toml"
    status, current = Status.OK, "no broad trusted path"
    paths: list[str] = []
    try:
        config = _toml(path) or {}
        settings = config.get("settings")
        if isinstance(settings, dict):
            listed = cast(dict[str, object], settings).get("trusted_config_paths")
            paths += [p for p in cast(list[object], listed or []) if isinstance(p, str)]
    except ValueError:
        status, current = Status.UNREADABLE, "doesn't parse"
    if from_env := env.environ.get("MISE_TRUSTED_CONFIG_PATHS"):
        paths += from_env.split(os.pathsep)
    if broad := [p for p in paths if _broad(env, p)]:
        status, current = Status.RISKY, f"trusted_config_paths {', '.join(broad)}"
    yield Check(
        area="mise",
        setting="no trusted_config_paths over home, Downloads or Desktop",
        status=status,
        current=current,
        blocks="mise config files whose tasks and env load without mise trust",
        breaks="you run mise trust once per project",
        fix=f"remove the broad path from trusted_config_paths in {path}",
        where=str(path),
    )


# AI coding agents -----------------------------------------------------------


def _claude(claude_dir: Path) -> Iterator[Check]:
    path = claude_dir / "settings.json"
    settings: dict[str, object] = {}
    unreadable = False
    if (text := _read_small(path)) is not None:
        try:
            parsed = parse_jsonc(text)
            if not isinstance(parsed, dict):
                raise ValueError("not an object")
            settings = cast(dict[str, object], parsed)
        except ValueError:
            unreadable = True
    mcp = settings.get("enableAllProjectMcpServers")
    yield Check(
        area="Claude Code",
        setting="enableAllProjectMcpServers is not true",
        status=Status.UNREADABLE if unreadable else Status.RISKY if mcp is True else Status.OK,
        current=_shown(mcp, None),
        blocks="MCP servers listed in a project's .mcp.json starting without asking",
        breaks="you approve each project's servers once",
        fix=f'remove "enableAllProjectMcpServers": true from {path}',
        where=str(path),
        edits=(Edit(path, partial(set_json_key, key="enableAllProjectMcpServers", value=False)),),
    )
    mode = _setting(settings, "permissions.defaultMode")
    yield Check(
        area="Claude Code",
        setting='permissions.defaultMode is not "bypassPermissions"',
        status=Status.UNREADABLE
        if unreadable
        else Status.RISKY
        if mode == "bypassPermissions"
        else Status.OK,
        current=_shown(mode, None),
        blocks="commands a project's files talk the agent into running, without a prompt",
        breaks="the agent asks before running commands",
        fix=f'remove "defaultMode": "bypassPermissions" from {path}',
        where=str(path),
    )
    yield _hook_check("Claude Code", path, settings, unreadable, "")


def _codex(codex_dir: Path) -> Iterator[Check]:
    path = codex_dir / "config.toml"
    status = Status.OK
    try:
        config = _toml(path) or {}
    except ValueError:
        config, status = {}, Status.UNREADABLE
    approval = config.get("approval_policy")
    sandbox = config.get("sandbox_mode")
    if approval == "never" and sandbox == "danger-full-access":
        status = Status.RISKY
    yield Check(
        area="Codex",
        setting="not approval_policy never with sandbox_mode danger-full-access",
        status=status,
        current=f"approval_policy {_shown(approval, None)}, sandbox_mode {_shown(sandbox, None)}",
        blocks="commands a project's files talk the agent into running, with no sandbox",
        breaks="the agent asks before leaving its sandbox",
        fix=f"remove approval_policy and sandbox_mode from {path}, or set a sandbox",
        where=str(path),
    )
    hooks_path = codex_dir / "hooks.json"
    hooks: dict[str, object] = {}
    unreadable = False
    if (text := _read_small(hooks_path)) is not None:
        try:
            parsed = json.loads(text)
            if not isinstance(parsed, dict):
                raise ValueError("not an object")
            hooks = cast(dict[str, object], parsed)
        except ValueError:
            unreadable = True
    if not agent.has_hook(hooks) and agent.has_hook(config):
        hooks_path, hooks = path, config
    check = _hook_check(
        "Codex", hooks_path, hooks, unreadable, ", then trust the hook with /hooks in Codex"
    )
    note = "Codex runs the new hook only after you trust it with /hooks"
    yield dataclasses.replace(
        check, edits=tuple(dataclasses.replace(e, note=note) for e in check.edits)
    )


def _hook_check(
    area: str, path: Path, config: Mapping[str, object], unreadable: bool, extra: str
) -> Check:
    found = agent.has_hook(config)
    return Check(
        area=area,
        setting="dontrun hook runs before each prompt (UserPromptSubmit)",
        status=Status.OK if found else Status.UNREADABLE if unreadable else Status.MISSING,
        current="set" if found else "not set",
        blocks="the agent acting on a booby-trapped folder before you've seen dontrun's "
        "findings, when you start it without dontrun guard",
        breaks="the first prompt in each session waits for a scan of the folder",
        fix=f"add the output of 'dontrun hook --print-config' to {path}{extra}",
        where=str(path),
        edits=(Edit(path, partial(add_hook, entry=agent.HOOK_ENTRY)),),
    )


def _jsonc_object(path: Path) -> tuple[dict[str, object], bool]:
    """A JSON-with-comments file as a dict, and whether it failed to parse."""
    text = _read_small(path)
    if text is None:
        return {}, False
    try:
        parsed = parse_jsonc(text)
    except ValueError:
        return {}, True
    if not isinstance(parsed, dict):
        return {}, True
    return cast(dict[str, object], parsed), False


# Gemini CLI 0.4x reads trustedFolders.json as {path: level}. TRUST_PARENT
# trusts the folder above the listed path, and everything below a trusted
# folder is trusted too.
_GEMINI_TRUSTED = {"TRUST_FOLDER", "TRUST_PARENT"}


def _gemini(env: Env, gemini_dir: Path) -> Iterator[Check]:
    path = gemini_dir / "settings.json"
    settings, unreadable = _jsonc_object(path)
    # The settings schema's default is true.
    enabled = _setting(settings, "security.folderTrust.enabled")
    yield Check(
        area="Gemini CLI",
        setting="security.folderTrust.enabled is not false",
        status=Status.UNREADABLE if unreadable else Status.RISKY if enabled is False else Status.OK,
        current=_shown(enabled, True),
        blocks="a project's .gemini/settings.json, MCP servers and .env loading before "
        "you trust the folder",
        breaks="Gemini CLI asks whether to trust each new folder",
        fix=f'set "security": {{"folderTrust": {{"enabled": true}}}} in {path}',
        where=str(path),
    )
    trusted_path = Path(
        env.environ.get("GEMINI_CLI_TRUSTED_FOLDERS_PATH") or gemini_dir / "trustedFolders.json"
    )
    rules, unreadable = _jsonc_object(trusted_path)
    broad = sorted(
        folder
        for folder, level in rules.items()
        if level in _GEMINI_TRUSTED
        and _broad(env, str(Path(folder).parent) if level == "TRUST_PARENT" else folder)
    )
    yield Check(
        area="Gemini CLI",
        setting="no trusted folder over home, Downloads or Desktop",
        status=Status.UNREADABLE if unreadable else Status.RISKY if broad else Status.OK,
        current=f"trusts {', '.join(broad)}" if broad else "no broad trusted folder",
        blocks="project settings, MCP servers and .env files that load without asking, "
        "in every folder under a trusted one",
        breaks="you trust each project once",
        fix=f"remove the broad folders from {trusted_path}",
        where=str(trusted_path),
    )


def _copilot(env: Env, copilot_dir: Path) -> Iterator[Check]:
    # trustedFolders lives in config.json, which the CLI manages itself.
    path = copilot_dir / "config.json"
    state, unreadable = _jsonc_object(path)
    folders = state.get("trustedFolders")
    listed = (
        [f for f in cast(list[object], folders) if isinstance(f, str)]
        if isinstance(folders, list)
        else []
    )
    broad = [folder for folder in listed if _broad(env, folder)]
    yield Check(
        area="Copilot CLI",
        setting="no trusted folder over home, Downloads or Desktop",
        status=Status.UNREADABLE if unreadable else Status.RISKY if broad else Status.OK,
        current=f"trusts {', '.join(broad)}" if broad else "no broad trusted folder",
        blocks="project MCP servers and config that load without asking, in every folder "
        "under a trusted one",
        breaks="you trust each project once",
        fix=f"remove the broad folders from trustedFolders in {path}",
        where=str(path),
    )
    path = copilot_dir / "settings.json"
    settings, unreadable = _jsonc_object(path)
    mode = settings.get("defaultPermissionMode")
    yield Check(
        area="Copilot CLI",
        setting='defaultPermissionMode is not "allow-all"',
        status=Status.UNREADABLE
        if unreadable
        else Status.RISKY
        if mode == "allow-all"
        else Status.OK,
        current=_shown(mode, None),
        blocks="commands a project's files talk the agent into running, without a prompt",
        breaks="the agent asks before running commands",
        fix=f'remove "defaultPermissionMode": "allow-all" from {path}',
        where=str(path),
    )


# Package managers -----------------------------------------------------------


def _ini_value(path: Path, key: str) -> str | None:
    """The last `key = value` line in an npm-style config file."""
    value = None
    try:
        if path.stat().st_size > MAX_CONFIG_SIZE:
            return None
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    pattern = re.compile(rf"^\s*{re.escape(key)}\s*=\s*(.*?)\s*$")
    for line in lines:
        if match := pattern.match(line):
            value = match.group(1).strip("\"'")
    return value


def _npm(env: Env) -> Iterator[Check]:
    path = Path(env.environ.get("NPM_CONFIG_USERCONFIG") or env.home / ".npmrc").expanduser()
    value = _ini_value(path, "ignore-scripts")
    from_env = env.environ.get("NPM_CONFIG_IGNORE_SCRIPTS") or env.environ.get(
        "npm_config_ignore_scripts"
    )
    if from_env is not None:
        value = from_env
    yield Check(
        area="npm",
        setting="ignore-scripts=true",
        status=Status.OK if value == "true" else Status.MISSING,
        current=value or "not set",
        blocks="preinstall, install and postinstall scripts in a project and its dependencies. "
        "A project's own .npmrc can turn them back on; a dontrun scan warns about that",
        breaks="packages that build on install, such as esbuild and sharp, need npm rebuild",
        fix=f"add ignore-scripts=true to {path}",
        where=str(path),
        # A value from the environment wins over the file, so editing it won't help.
        edits=()
        if from_env is not None
        else (Edit(path, partial(append_ini_value, key="ignore-scripts", value="true")),),
    )


_YARN_SCRIPTS = re.compile(r"^enableScripts\s*:\s*(\S+)\s*$", re.MULTILINE)


def _yarn(env: Env) -> Iterator[Check]:
    berry = env.home / ".yarnrc.yml"
    classic = env.home / ".yarnrc"
    value = None
    where = str(berry)
    found: list[str] = []
    try:
        if berry.is_file() and berry.stat().st_size <= MAX_CONFIG_SIZE:
            found = _YARN_SCRIPTS.findall(berry.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        pass
    if found:
        value = f"enableScripts: {found[-1]}"
    ok = bool(found) and found[-1].strip("\"'") == "false"
    if not ok and classic.is_file():
        classic_value = _classic_yarn_value(classic)
        if classic_value is not None:
            value, where = f"ignore-scripts {classic_value}", str(classic)
            ok = classic_value == "true"
    yield Check(
        area="Yarn",
        setting="enableScripts: false (Yarn 2+) or ignore-scripts true (Yarn 1)",
        status=Status.OK if ok else Status.MISSING,
        current=value or "not set",
        blocks="install scripts in a project and its dependencies. A project's own "
        ".yarnrc.yml can turn them back on; a dontrun scan warns about that",
        breaks="packages that build on install need yarn rebuild",
        fix=f"add enableScripts: false to {berry}, or ignore-scripts true to {classic}",
        where=where,
        edits=(Edit(berry, partial(set_line, key="enableScripts", line="enableScripts: false")),)
        + (
            (Edit(classic, partial(set_line, key="ignore-scripts", line="ignore-scripts true")),)
            if classic.is_file()
            else ()
        ),
    )


def _classic_yarn_value(path: Path) -> str | None:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    found = re.findall(r'^\s*"?ignore-scripts"?\s+"?(\w+)"?\s*$', text, re.MULTILINE)
    return found[-1] if found else None


# Applying fixes -------------------------------------------------------------


def needs_fix(check: Check) -> bool:
    return check.status in (Status.MISSING, Status.RISKY)


@dataclass(frozen=True, slots=True)
class Applied:
    path: Path
    backup: Path | None


def backup_path(path: Path, stamp: str) -> Path:
    return path.with_name(f"{path.name}.dontrun-{stamp}.bak")


def stamp_now() -> str:
    return datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")


def apply_edit(edit: Edit, stamp: str, touched: set[Path]) -> Applied:
    """Make one edit. Raises CantEditError or OSError and then changes nothing.

    `touched` holds the files this run has already changed. The first change
    to a file that existed before the run copies it to a backup next to it.
    A symlinked file, as dotfile managers make, is edited where it points.
    """
    path = edit.path.resolve() if edit.path.is_symlink() else edit.path
    old: str | None = None
    if path.exists():
        if not path.is_file() or path.stat().st_size > MAX_CONFIG_SIZE:
            raise CantEditError("it isn't a small regular file")
        try:
            old = path.read_text(encoding="utf-8")
        except UnicodeDecodeError as err:
            raise CantEditError("it isn't UTF-8 text") from err
    new = edit.change(old)
    if edit.folder is not None:
        edit.folder.mkdir(parents=True, exist_ok=True)
    backup = None
    if old is not None and path not in touched:
        backup = backup_path(path, stamp)
        if not backup.exists():
            shutil.copy2(path, backup)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.dontrun-{stamp}.tmp")
    try:
        temp.write_text(new, encoding="utf-8")
        if old is not None:
            shutil.copymode(path, temp)
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)
    touched.add(path)
    return Applied(path, backup)


# Output ---------------------------------------------------------------------

_PAINT = {
    Status.OK: "\033[32m",
    Status.MISSING: "\033[33m",
    Status.RISKY: "\033[1;31m",
    Status.UNREADABLE: "\033[1;31m",
}
_RESET = "\033[0m"

CLOSING = (
    "These settings don't stop code that runs when you build or start a project, "
    "such as an infected postcss.config.mjs. Scan a project with dontrun before you run it."
)


def exit_code(areas: list[tuple[str, list[Check] | None]]) -> int:
    statuses = {c.status for _, checks in areas for c in checks or []}
    return 0 if statuses <= {Status.OK} else 1


def summary(areas: list[tuple[str, list[Check] | None]]) -> str:
    counts = {status: 0 for status in Status}
    for _, checks in areas:
        for check in checks or []:
            counts[check.status] += 1
    order = (Status.RISKY, Status.UNREADABLE, Status.MISSING, Status.OK)
    parts = [f"{counts[s]} {s.value}" for s in order if counts[s] or s is Status.OK]
    return "Your settings: " + ", ".join(parts) + "."


def to_text(areas: list[tuple[str, list[Check] | None]], *, color: bool = False) -> str:
    def paint(status: Status) -> str:
        label = f"{status.value:<10}"
        return f"{_PAINT[status]}{label}{_RESET}" if color else label

    lines: list[str] = [summary(areas), ""]
    for area, checks in areas:
        if checks is None:
            lines.append(f"{area}: {NOT_INSTALLED}")
            continue
        lines.append(area)
        for check in checks:
            lines.append(f"  {paint(check.status)} {check.setting}")
            if check.status is Status.OK:
                continue
            pad = " " * 13
            lines.append(f"{pad}now: {safe(check.current)}")
            lines.append(f"{pad}blocks: {check.blocks}")
            lines.append(f"{pad}breaks: {check.breaks}")
            lines.append(f"{pad}fix: {safe(check.fix)}")
    fixable = sum(1 for _, checks in areas for c in checks or [] if needs_fix(c) and c.edits)
    if fixable:
        lines += ["", f"dontrun harden --apply can make {fixable} of these changes for you."]
    lines += ["", CLOSING]
    return "\n".join(lines)


def to_json(areas: list[tuple[str, list[Check] | None]]) -> str:
    doc = {
        "tool": "dontrun",
        "command": "harden",
        "version": __version__,
        "areas": [
            {
                "area": area,
                "installed": checks is not None,
                "checks": [
                    {
                        "setting": c.setting,
                        "status": c.status.value,
                        "current": c.current,
                        "blocks": c.blocks,
                        "breaks": c.breaks,
                        "fix": c.fix,
                        "file": c.where,
                    }
                    for c in checks or []
                ],
            }
            for area, checks in areas
        ],
    }
    return json.dumps(doc, indent=2)
