"""Text edits for `dontrun harden --apply`.

Each function takes a config file's current text, or None when the file
doesn't exist, and returns the new text. They change as little as they can,
so comments and formatting elsewhere in the file stay as they are. A file
they can't edit safely raises CantEdit with the reason, and the caller tells
the user to make that change by hand.
"""

import json
import re
from collections.abc import Mapping
from typing import cast


class CantEditError(Exception):
    """The file can't be changed safely by a program. The message says why."""


def _with_newline(text: str) -> str:
    return text if not text or text.endswith("\n") else text + "\n"


def append_git_value(text: str | None, section: str, key: str, value: str) -> str:
    """Add `[section] key = value` at the end, where git reads it last."""
    return f"{_with_newline(text or '')}[{section}]\n\t{key} = {value}\n"


def append_ini_value(text: str | None, key: str, value: str) -> str:
    """Add `key=value` at the end of an npm-style file, where it wins."""
    return f"{_with_newline(text or '')}{key}={value}\n"


def set_line(text: str | None, key: str, line: str) -> str:
    """Replace every top-level `key...` line with `line`, or add it at the end.

    For flat files such as .yarnrc.yml (`enableScripts: false`) and
    .yarnrc (`ignore-scripts true`).
    """
    pattern = re.compile(rf'^"?{re.escape(key)}"?[ \t:].*$', re.MULTILINE)
    if text is not None and pattern.search(text):
        return pattern.sub(line.replace("\\", "\\\\"), text)
    return f"{_with_newline(text or '')}{line}\n"


# JSON with comments ---------------------------------------------------------

# Strings, comments and the characters that open or close a level.
_JSONC_TOKEN = re.compile(r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*.*?\*/|[{}\[\]]', re.DOTALL)
_SCALAR = re.compile(r'\s*:\s*("(?:\\.|[^"\\])*"|true|false|null|-?\d[\d.eE+-]*)')


def set_json_key(text: str | None, key: str, value: object) -> str:
    """Set a top-level key in a JSON or JSONC file, keeping its comments.

    Replaces the key's value when it is a string, number, true, false or
    null. Otherwise adds the key right after the opening brace.
    """
    encoded = json.dumps(value)
    if text is None or not text.strip():
        return f"{{\n  {json.dumps(key)}: {encoded}\n}}\n"
    depth = 0
    opening = -1
    last: tuple[int, int] | None = None
    for match in _JSONC_TOKEN.finditer(text):
        piece = match.group(0)
        if piece in "{[":
            depth += 1
            if opening < 0:
                if piece != "{":
                    raise CantEditError("it isn't a JSON object")
                opening = match.end()
        elif piece in "}]":
            depth -= 1
        elif depth == 1 and piece.startswith('"') and _is_key(piece, key):
            if scalar := _SCALAR.match(text, match.end()):
                # The editors read the last copy of a repeated key.
                last = scalar.span(1)
            elif re.match(r"\s*:", text[match.end() :]):
                raise CantEditError(f"{key} holds an object or a list")
    if last is not None:
        return text[: last[0]] + encoded + text[last[1] :]
    if opening < 0:
        raise CantEditError("it isn't a JSON object")
    rest = text[opening:]
    empty = re.fullmatch(r"\s*}\s*", _strip_comments(rest)) is not None
    insert = f"\n{_indent(rest)}{json.dumps(key)}: {encoded}"
    if not empty:
        insert += ","
    if not rest.startswith("\n"):
        insert += "\n"
    return text[:opening] + insert + rest


def _is_key(token: str, key: str) -> bool:
    try:
        return json.loads(token) == key
    except ValueError:
        return False


def _strip_comments(text: str) -> str:
    def keep(match: re.Match[str]) -> str:
        token = match.group(0)
        return " " if token.startswith("/") else token

    return _JSONC_TOKEN.sub(keep, text)


def _indent(rest: str) -> str:
    """The indent of the first key after the opening brace, or two spaces."""
    found = re.match(r"\n([ \t]+)\S", rest)
    return found.group(1) if found else "  "


def add_hook(text: str | None, entry: Mapping[str, object]) -> str:
    """Add a UserPromptSubmit hook group to a settings file in plain JSON.

    Rewrites the file with two-space indents, so it refuses a file with
    comments rather than dropping them.
    """
    if text is None or not text.strip():
        config: dict[str, object] = {}
    else:
        try:
            parsed = json.loads(text)
        except ValueError as err:
            raise CantEditError("it has comments or isn't plain JSON") from err
        if not isinstance(parsed, dict):
            raise CantEditError("it isn't a JSON object")
        config = cast(dict[str, object], parsed)
    hooks = config.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise CantEditError('its "hooks" isn\'t an object')
    groups = cast(dict[str, object], hooks).setdefault("UserPromptSubmit", [])
    if not isinstance(groups, list):
        raise CantEditError('its "UserPromptSubmit" hooks aren\'t a list')
    # A copy, so the caller's entry never changes.
    cast(list[object], groups).append(json.loads(json.dumps(entry)))
    return json.dumps(config, indent=2) + "\n"
