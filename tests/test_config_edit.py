import json

import pytest

from dontrun import agent
from dontrun.config_edit import (
    CantEditError,
    add_hook,
    append_git_value,
    append_ini_value,
    set_json_key,
    set_line,
)
from dontrun.harden import parse_jsonc


def test_append_git_value_keeps_the_file() -> None:
    text = "[user]\n\tname = x"
    assert append_git_value(text, "core", "hooksPath", "~/h") == (
        "[user]\n\tname = x\n[core]\n\thooksPath = ~/h\n"
    )
    assert append_git_value(None, "safe", "bareRepository", "explicit") == (
        "[safe]\n\tbareRepository = explicit\n"
    )


def test_append_ini_value() -> None:
    assert append_ini_value("registry=x\n", "ignore-scripts", "true") == (
        "registry=x\nignore-scripts=true\n"
    )


def test_set_line_replaces_or_appends() -> None:
    assert set_line("a: 1\nenableScripts: true\n", "enableScripts", "enableScripts: false") == (
        "a: 1\nenableScripts: false\n"
    )
    assert set_line("a: 1", "enableScripts", "enableScripts: false") == (
        "a: 1\nenableScripts: false\n"
    )
    # An indented key belongs to a nested block and stays.
    nested = "packageExtensions:\n  enableScripts: true\n"
    assert set_line(nested, "enableScripts", "enableScripts: false").endswith(
        "  enableScripts: true\nenableScripts: false\n"
    )


@pytest.mark.parametrize(
    "text",
    [
        None,
        "",
        "{}",
        "{\n}\n",
        '{\n  "a": 1\n}\n',
        '{"a": 1}',
        '// my settings\n{\n    // tabs\n    "a": 1, /* x */\n    "b": [1, 2],\n}\n',
        '{\n  "task.allowAutomaticTasks": "on",\n  "z": "task.allowAutomaticTasks"\n}',
        '{"task.allowAutomaticTasks": "on", "task.allowAutomaticTasks": "ask"}',
        '{"nested": {"task.allowAutomaticTasks": "on"}}',
    ],
)
def test_set_json_key(text: str | None) -> None:
    out = set_json_key(text, "task.allowAutomaticTasks", "off")
    parsed = parse_jsonc(out)
    assert isinstance(parsed, dict)
    assert parsed["task.allowAutomaticTasks"] == "off"
    if text and "nested" in text:
        assert parsed["nested"] == {"task.allowAutomaticTasks": "on"}


def test_set_json_key_keeps_comments_and_other_keys() -> None:
    text = '// my settings\n{\n    // tabs\n    "editor.tabSize": 4,\n}\n'
    out = set_json_key(text, "security.workspace.trust.enabled", True)
    assert out == (
        '// my settings\n{\n    "security.workspace.trust.enabled": true,\n'
        '    // tabs\n    "editor.tabSize": 4,\n}\n'
    )


def test_set_json_key_replaces_in_place() -> None:
    text = '{\n  "enableAllProjectMcpServers": true, // yes\n  "a": 1\n}\n'
    assert set_json_key(text, "enableAllProjectMcpServers", False) == (
        '{\n  "enableAllProjectMcpServers": false, // yes\n  "a": 1\n}\n'
    )


@pytest.mark.parametrize("text", ["[1, 2]", '{"task.allowAutomaticTasks": {"x": 1}}', "1"])
def test_set_json_key_refuses(text: str) -> None:
    with pytest.raises(CantEditError):
        set_json_key(text, "task.allowAutomaticTasks", "off")


def test_add_hook() -> None:
    text = '{\n  "model": "x",\n  "hooks": {"Stop": []}\n}'
    out = json.loads(add_hook(text, agent.HOOK_ENTRY))
    assert out["model"] == "x"
    assert out["hooks"]["Stop"] == []
    assert agent.has_hook(out)
    assert agent.has_hook(json.loads(add_hook(None, agent.HOOK_ENTRY)))


@pytest.mark.parametrize(
    "text", ['{"a": 1, // c\n}', "[]", '{"hooks": []}', '{"hooks": {"UserPromptSubmit": {}}}']
)
def test_add_hook_refuses(text: str) -> None:
    with pytest.raises(CantEditError):
        add_hook(text, agent.HOOK_ENTRY)
