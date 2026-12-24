import json
from pathlib import Path

import pytest

from dontrun import cli, harden
from dontrun.harden import Env, Status


def make_env(
    home: Path,
    *,
    platform: str = "darwin",
    environ: dict[str, str] | None = None,
    installed: tuple[str, ...] = ("npm", "yarn"),
) -> Env:
    return Env(
        home=home,
        environ=environ or {},
        platform=platform,
        which=lambda name: f"/usr/bin/{name}" if name in installed else None,
    )


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def statuses(env: Env) -> dict[tuple[str, str], Status]:
    return {
        (area, check.setting.split()[0]): check.status
        for area, checks in harden.run(env)
        for check in checks or []
    }


def installed_areas(env: Env) -> set[str]:
    return {area for area, checks in harden.run(env) if checks is not None}


MAC_SUPPORT = Path("Library/Application Support")


# git


def test_git_settings_missing_on_a_fresh_home(tmp_path: Path) -> None:
    found = statuses(make_env(tmp_path))
    assert found["git", "core.hooksPath"] is Status.MISSING
    assert found["git", "safe.bareRepository"] is Status.MISSING


def test_git_settings_ok(tmp_path: Path) -> None:
    write(
        tmp_path / ".gitconfig",
        "[core]\n\thooksPath = ~/.config/git/no-hooks\n[safe]\n\tbareRepository = explicit\n",
    )
    found = statuses(make_env(tmp_path))
    assert found["git", "core.hooksPath"] is Status.OK
    assert found["git", "safe.bareRepository"] is Status.OK


def test_git_follows_includes(tmp_path: Path) -> None:
    write(tmp_path / ".gitconfig", "[include]\n\tpath = extra.gitconfig\n")
    write(tmp_path / "extra.gitconfig", "[core]\n\thooksPath = /tmp/none\n")
    assert statuses(make_env(tmp_path))["git", "core.hooksPath"] is Status.OK


def test_git_reads_xdg_config(tmp_path: Path) -> None:
    write(tmp_path / ".config" / "git" / "config", "[core]\n\thooksPath = /tmp/none\n")
    assert statuses(make_env(tmp_path))["git", "core.hooksPath"] is Status.OK


def test_git_config_global_override(tmp_path: Path) -> None:
    write(tmp_path / ".gitconfig", "[core]\n\thooksPath = /tmp/none\n")
    write(tmp_path / "other", "[user]\n\tname = x\n")
    env = make_env(tmp_path, environ={"GIT_CONFIG_GLOBAL": str(tmp_path / "other")})
    assert statuses(env)["git", "core.hooksPath"] is Status.MISSING


def test_git_other_bare_repository_value_is_missing(tmp_path: Path) -> None:
    write(tmp_path / ".gitconfig", "[safe]\n\tbareRepository = all\n")
    assert statuses(make_env(tmp_path))["git", "safe.bareRepository"] is Status.MISSING


def test_git_unreadable_config(tmp_path: Path) -> None:
    write(tmp_path / ".gitconfig", "[core\nthis is not a config\n")
    assert statuses(make_env(tmp_path))["git", "core.hooksPath"] is Status.UNREADABLE


# Editors


def test_editors_not_installed(tmp_path: Path) -> None:
    areas = installed_areas(make_env(tmp_path))
    assert not areas & {"VS Code", "Cursor", "Windsurf", "VSCodium"}


def test_vscode_defaults(tmp_path: Path) -> None:
    (tmp_path / MAC_SUPPORT / "Code" / "User").mkdir(parents=True)
    found = statuses(make_env(tmp_path))
    assert found["VS Code", "task.allowAutomaticTasks"] is Status.MISSING
    assert found["VS Code", "security.workspace.trust.enabled"] is Status.OK


def test_cursor_defaults_are_risky(tmp_path: Path) -> None:
    (tmp_path / MAC_SUPPORT / "Cursor" / "User").mkdir(parents=True)
    found = statuses(make_env(tmp_path))
    assert found["Cursor", "task.allowAutomaticTasks"] is Status.RISKY
    assert found["Cursor", "security.workspace.trust.enabled"] is Status.RISKY


def test_unchecked_editor_defaults_are_missing(tmp_path: Path) -> None:
    (tmp_path / MAC_SUPPORT / "Windsurf" / "User").mkdir(parents=True)
    found = statuses(make_env(tmp_path))
    assert found["Windsurf", "task.allowAutomaticTasks"] is Status.MISSING
    assert found["Windsurf", "security.workspace.trust.enabled"] is Status.MISSING


def test_editor_settings_with_comments_and_trailing_commas(tmp_path: Path) -> None:
    write(
        tmp_path / MAC_SUPPORT / "Cursor" / "User" / "settings.json",
        """{
  // tasks
  "task.allowAutomaticTasks": "off", /* inline */
  "security.workspace.trust.enabled": true,
  "http.proxy": "http://example.com/a//b",
}
""",
    )
    found = statuses(make_env(tmp_path))
    assert found["Cursor", "task.allowAutomaticTasks"] is Status.OK
    assert found["Cursor", "security.workspace.trust.enabled"] is Status.OK


def test_editor_nested_settings(tmp_path: Path) -> None:
    write(
        tmp_path / MAC_SUPPORT / "Code" / "User" / "settings.json",
        '{"task": {"allowAutomaticTasks": "on"}, "security.workspace.trust.enabled": false}',
    )
    found = statuses(make_env(tmp_path))
    assert found["VS Code", "task.allowAutomaticTasks"] is Status.RISKY
    assert found["VS Code", "security.workspace.trust.enabled"] is Status.RISKY


def test_editor_unreadable_settings(tmp_path: Path) -> None:
    write(tmp_path / MAC_SUPPORT / "Code" / "User" / "settings.json", "{ not json")
    found = statuses(make_env(tmp_path))
    assert found["VS Code", "task.allowAutomaticTasks"] is Status.UNREADABLE


def test_comment_markers_inside_strings_survive() -> None:
    assert harden.parse_jsonc('{"a": "x // y /* z */", "b": [1,],}') == {
        "a": "x // y /* z */",
        "b": [1],
    }


@pytest.mark.parametrize(
    ("platform", "environ", "folder"),
    [
        ("linux", {}, Path(".config/Code/User")),
        ("linux", {"XDG_CONFIG_HOME": "XDG"}, Path("XDG/Code/User")),
        ("win32", {"APPDATA": "Roaming"}, Path("Roaming/Code/User")),
    ],
)
def test_editor_folders_per_platform(
    tmp_path: Path, platform: str, environ: dict[str, str], folder: Path
) -> None:
    environ = {k: str(tmp_path / v) for k, v in environ.items()}
    (tmp_path / folder).mkdir(parents=True)
    env = make_env(tmp_path, platform=platform, environ=environ)
    assert "VS Code" in installed_areas(env)


# Package managers


def test_package_managers_not_installed(tmp_path: Path) -> None:
    areas = installed_areas(make_env(tmp_path, installed=()))
    assert not areas & {"npm", "Yarn"}


def test_npm_and_yarn_missing(tmp_path: Path) -> None:
    found = statuses(make_env(tmp_path))
    assert found["npm", "ignore-scripts=true"] is Status.MISSING
    assert found["Yarn", "enableScripts:"] is Status.MISSING


def test_npm_and_yarn_ok(tmp_path: Path) -> None:
    write(tmp_path / ".npmrc", "registry=https://registry.npmjs.org/\nignore-scripts = true\n")
    write(tmp_path / ".yarnrc.yml", "nodeLinker: node-modules\nenableScripts: false\n")
    found = statuses(make_env(tmp_path))
    assert found["npm", "ignore-scripts=true"] is Status.OK
    assert found["Yarn", "enableScripts:"] is Status.OK


def test_yarn_classic(tmp_path: Path) -> None:
    write(tmp_path / ".yarnrc", "ignore-scripts true\n")
    assert statuses(make_env(tmp_path))["Yarn", "enableScripts:"] is Status.OK


def test_npm_environment_variable_wins(tmp_path: Path) -> None:
    write(tmp_path / ".npmrc", "ignore-scripts=true\n")
    env = make_env(tmp_path, environ={"NPM_CONFIG_IGNORE_SCRIPTS": "false"})
    assert statuses(env)["npm", "ignore-scripts=true"] is Status.MISSING


# Output and promises


def test_exit_code(tmp_path: Path) -> None:
    assert harden.exit_code(harden.run(make_env(tmp_path))) == 1
    write(
        tmp_path / ".gitconfig",
        "[core]\n\thooksPath = /tmp/none\n[safe]\n\tbareRepository = explicit\n",
    )
    assert harden.exit_code(harden.run(make_env(tmp_path, installed=()))) == 0


def test_text_output(tmp_path: Path) -> None:
    (tmp_path / MAC_SUPPORT / "Cursor" / "User").mkdir(parents=True)
    text = harden.to_text(harden.run(make_env(tmp_path, installed=("npm",))))
    assert "Cursor\n  risky" in text
    assert "Yarn: not installed" in text
    assert "fix: git config --global safe.bareRepository explicit" in text
    assert text.endswith(harden.CLOSING)


def test_json_output(tmp_path: Path) -> None:
    doc = json.loads(harden.to_json(harden.run(make_env(tmp_path))))
    assert doc["command"] == "harden"
    git = next(a for a in doc["areas"] if a["area"] == "git")
    assert git["installed"] is True
    assert {c["status"] for c in git["checks"]} == {"missing"}


def test_text_escapes_control_characters(tmp_path: Path) -> None:
    write(tmp_path / ".gitconfig", "[safe]\n\tbareRepository = x\x1b[2J\n")
    text = harden.to_text(harden.run(make_env(tmp_path)))
    assert "\x1b" not in text


def test_harden_writes_nothing(tmp_path: Path) -> None:
    write(tmp_path / ".gitconfig", "[user]\n\tname = x\n")
    write(tmp_path / MAC_SUPPORT / "Cursor" / "User" / "settings.json", "{}")
    before = {p: p.stat().st_mtime_ns for p in tmp_path.rglob("*")}
    harden.to_text(harden.run(make_env(tmp_path)))
    after = {p: p.stat().st_mtime_ns for p in tmp_path.rglob("*")}
    assert before == after


def test_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(Env, "current", lambda: make_env(tmp_path))
    assert cli.run(["harden", "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["command"] == "harden"


# Shell prompt


def prompt_status(env: Env) -> list[Status]:
    return [
        c.status for area, checks in harden.run(env) if area == "Shell prompt" for c in checks or []
    ]


OMZ = 'export ZSH="$HOME/.oh-my-zsh"\n{theme}\nsource $ZSH/oh-my-zsh.sh\n'


@pytest.mark.parametrize(
    ("zshrc", "expected"),
    [
        ("", [Status.OK]),
        (OMZ.format(theme='ZSH_THEME="robbyrussell"'), [Status.RISKY]),
        (OMZ.format(theme=""), [Status.RISKY]),
        (OMZ.format(theme='ZSH_THEME="powerlevel10k/powerlevel10k"'), [Status.OK]),
        (OMZ.format(theme='# ZSH_THEME="powerlevel10k/powerlevel10k"'), [Status.RISKY]),
        ("# source $ZSH/oh-my-zsh.sh\n", [Status.OK]),
    ],
)
def test_zsh_prompt(tmp_path: Path, zshrc: str, expected: list[Status]) -> None:
    write(tmp_path / ".zshrc", zshrc)
    assert prompt_status(make_env(tmp_path)) == expected


def test_zsh_prompt_with_hide_dirty(tmp_path: Path) -> None:
    write(tmp_path / ".zshrc", OMZ.format(theme='ZSH_THEME="robbyrussell"'))
    write(tmp_path / ".gitconfig", "[oh-my-zsh]\n\thide-dirty = 1\n")
    assert prompt_status(make_env(tmp_path)) == [Status.MISSING]


def test_zdotdir(tmp_path: Path) -> None:
    write(tmp_path / "zdot" / ".zshrc", OMZ.format(theme='ZSH_THEME="robbyrussell"'))
    env = make_env(tmp_path, environ={"ZDOTDIR": str(tmp_path / "zdot")})
    assert prompt_status(env) == [Status.RISKY]


def test_bash_prompt_dirty_state(tmp_path: Path) -> None:
    write(tmp_path / ".bashrc", "source ~/git-prompt.sh\nGIT_PS1_SHOWDIRTYSTATE=1\n")
    assert prompt_status(make_env(tmp_path)) == [Status.RISKY]
    write(tmp_path / ".bashrc", "source ~/git-prompt.sh\n# GIT_PS1_SHOWDIRTYSTATE=1\n")
    assert prompt_status(make_env(tmp_path)) == [Status.OK]


# direnv and mise


@pytest.mark.parametrize(
    ("prefix", "expected"),
    [
        ("{home}", Status.RISKY),
        ("/", Status.RISKY),
        ("{home}/Downloads", Status.RISKY),
        ("{home}/Desktop/work", Status.RISKY),
        ("{home}/code", Status.OK),
        ("~/Downloads", Status.RISKY),
    ],
)
def test_direnv_whitelist(tmp_path: Path, prefix: str, expected: Status) -> None:
    write(
        tmp_path / ".config" / "direnv" / "direnv.toml",
        f"[whitelist]\nprefix = ['{prefix.format(home=tmp_path)}']\n",
    )
    env = make_env(tmp_path, installed=("direnv",), environ={"HOME": str(tmp_path)})
    found = statuses(env)
    assert found["direnv", "no"] is expected


def test_direnv_without_config(tmp_path: Path) -> None:
    assert statuses(make_env(tmp_path, installed=("direnv",)))["direnv", "no"] is Status.OK


def test_mise_trusted_paths(tmp_path: Path) -> None:
    write(
        tmp_path / ".config" / "mise" / "config.toml",
        f"[settings]\ntrusted_config_paths = ['{tmp_path}/code']\n",
    )
    env = make_env(tmp_path, installed=("mise",))
    assert statuses(env)["mise", "no"] is Status.OK
    env = make_env(
        tmp_path, installed=("mise",), environ={"MISE_TRUSTED_CONFIG_PATHS": str(tmp_path)}
    )
    assert statuses(env)["mise", "no"] is Status.RISKY


def test_unparsable_toml(tmp_path: Path) -> None:
    write(tmp_path / ".config" / "mise" / "config.toml", "[settings\n")
    assert statuses(make_env(tmp_path, installed=("mise",)))["mise", "no"] is Status.UNREADABLE


# AI coding agents


def test_claude_code(tmp_path: Path) -> None:
    write(tmp_path / ".claude" / "settings.json", "{}")
    found = statuses(make_env(tmp_path))
    assert found["Claude Code", "enableAllProjectMcpServers"] is Status.OK
    assert found["Claude Code", "permissions.defaultMode"] is Status.OK
    write(
        tmp_path / ".claude" / "settings.json",
        '{"enableAllProjectMcpServers": true, "permissions": {"defaultMode": "bypassPermissions"}}',
    )
    found = statuses(make_env(tmp_path))
    assert found["Claude Code", "enableAllProjectMcpServers"] is Status.RISKY
    assert found["Claude Code", "permissions.defaultMode"] is Status.RISKY


def test_codex(tmp_path: Path) -> None:
    write(tmp_path / ".codex" / "config.toml", 'approval_policy = "never"\n')
    assert statuses(make_env(tmp_path))["Codex", "not"] is Status.OK
    write(
        tmp_path / ".codex" / "config.toml",
        'approval_policy = "never"\nsandbox_mode = "danger-full-access"\n',
    )
    assert statuses(make_env(tmp_path))["Codex", "not"] is Status.RISKY


HOOK = json.dumps(
    {"hooks": {"UserPromptSubmit": [{"hooks": [{"type": "command", "command": "dontrun hook"}]}]}}
)


def test_dontrun_hook_for_claude_code(tmp_path: Path) -> None:
    write(tmp_path / ".claude" / "settings.json", "{}")
    assert statuses(make_env(tmp_path))["Claude Code", "dontrun"] is Status.MISSING
    write(tmp_path / ".claude" / "settings.json", HOOK)
    assert statuses(make_env(tmp_path))["Claude Code", "dontrun"] is Status.OK


def test_dontrun_hook_for_codex(tmp_path: Path) -> None:
    write(tmp_path / ".codex" / "config.toml", "")
    assert statuses(make_env(tmp_path))["Codex", "dontrun"] is Status.MISSING
    write(tmp_path / ".codex" / "hooks.json", HOOK)
    assert statuses(make_env(tmp_path))["Codex", "dontrun"] is Status.OK


def test_dontrun_hook_in_codex_config_toml(tmp_path: Path) -> None:
    write(
        tmp_path / ".codex" / "config.toml",
        '[[hooks.UserPromptSubmit]]\n[[hooks.UserPromptSubmit.hooks]]\ntype = "command"\n'
        'command = "dontrun hook"\n',
    )
    assert statuses(make_env(tmp_path))["Codex", "dontrun"] is Status.OK


def test_agents_not_installed(tmp_path: Path) -> None:
    assert not installed_areas(make_env(tmp_path)) & {"Claude Code", "Codex"}


def test_summary(tmp_path: Path) -> None:
    write(tmp_path / ".zshrc", OMZ.format(theme='ZSH_THEME="robbyrussell"'))
    line = harden.summary(harden.run(make_env(tmp_path, installed=())))
    assert line == "Your settings: 1 risky, 2 missing, 0 ok."


# Gemini CLI and Copilot CLI


def test_gemini_cli(tmp_path: Path) -> None:
    env = make_env(tmp_path)
    write(tmp_path / ".gemini" / "settings.json", "{}")
    found = statuses(env)
    assert found["Gemini CLI", "security.folderTrust.enabled"] is Status.OK
    assert found["Gemini CLI", "no"] is Status.OK
    write(
        tmp_path / ".gemini" / "settings.json",
        '// c\n{"security": {"folderTrust": {"enabled": false}}}',
    )
    write(
        tmp_path / ".gemini" / "trustedFolders.json",
        json.dumps({str(tmp_path / "code" / "app"): "TRUST_FOLDER"}),
    )
    found = statuses(env)
    assert found["Gemini CLI", "security.folderTrust.enabled"] is Status.RISKY
    assert found["Gemini CLI", "no"] is Status.OK


@pytest.mark.parametrize(
    ("folder", "level", "expected"),
    [
        ("Downloads", "TRUST_FOLDER", Status.RISKY),
        ("Downloads/x", "TRUST_PARENT", Status.RISKY),
        ("code", "TRUST_PARENT", Status.RISKY),
        ("code/app", "TRUST_PARENT", Status.OK),
        ("Downloads", "DO_NOT_TRUST", Status.OK),
    ],
)
def test_gemini_trusted_folders(tmp_path: Path, folder: str, level: str, expected: Status) -> None:
    write(tmp_path / ".gemini" / "trustedFolders.json", json.dumps({str(tmp_path / folder): level}))
    assert statuses(make_env(tmp_path))["Gemini CLI", "no"] is expected


def test_copilot_cli(tmp_path: Path) -> None:
    copilot = tmp_path / ".copilot"
    write(copilot / "config.json", "// managed\n" + json.dumps({"trustedFolders": [str(tmp_path)]}))
    write(copilot / "settings.json", '{"defaultPermissionMode": "allow-all"}')
    found = statuses(make_env(tmp_path))
    assert found["Copilot CLI", "no"] is Status.RISKY
    assert found["Copilot CLI", "defaultPermissionMode"] is Status.RISKY
    write(copilot / "config.json", json.dumps({"trustedFolders": [str(tmp_path / "code")]}))
    write(copilot / "settings.json", '{"defaultPermissionMode": "manual"}')
    found = statuses(make_env(tmp_path))
    assert found["Copilot CLI", "no"] is Status.OK
    assert found["Copilot CLI", "defaultPermissionMode"] is Status.OK


def test_new_agents_not_installed(tmp_path: Path) -> None:
    assert not installed_areas(make_env(tmp_path)) & {"Gemini CLI", "Copilot CLI"}
    found = installed_areas(make_env(tmp_path, installed=("gemini", "copilot")))
    assert {"Gemini CLI", "Copilot CLI"} <= found


# --apply


def apply_all(env: Env, stamp: str = "1") -> list[harden.Check]:
    """Apply every edit, like --apply --yes. Returns the checks it couldn't fix."""
    left: list[harden.Check] = []
    touched: set[Path] = set()
    for _, checks in harden.run(env):
        for check in checks or []:
            if not harden.needs_fix(check):
                continue
            if not check.edits:
                left.append(check)
            for edit in check.edits:
                harden.apply_edit(edit, stamp, touched)
    return left


def fixable_home(tmp_path: Path) -> Env:
    write(tmp_path / ".gitconfig", "[user]\n\tname = x\n")
    write(tmp_path / ".npmrc", "registry=https://registry.npmjs.org/\n")
    write(tmp_path / ".yarnrc", "ignore-scripts false\n")
    settings = tmp_path / MAC_SUPPORT / "Cursor" / "User" / "settings.json"
    write(settings, '// mine\n{\n    "editor.tabSize": 4,\n}\n')
    (tmp_path / MAC_SUPPORT / "Code" / "User").mkdir(parents=True)
    write(tmp_path / ".claude" / "settings.json", '{"enableAllProjectMcpServers": true}')
    (tmp_path / ".codex").mkdir()
    return make_env(tmp_path)


def test_apply_fixes_every_edit(tmp_path: Path) -> None:
    env = fixable_home(tmp_path)
    assert apply_all(env) == []
    after = harden.run(env)
    assert {c.status for _, checks in after for c in checks or []} == {Status.OK}
    assert (tmp_path / ".config" / "git" / "no-hooks").is_dir()
    assert (tmp_path / ".gitconfig").read_text().startswith("[user]\n\tname = x\n[core]")
    cursor = (tmp_path / MAC_SUPPORT / "Cursor" / "User" / "settings.json").read_text()
    assert cursor.startswith("// mine\n") and '"editor.tabSize": 4' in cursor
    claude = json.loads((tmp_path / ".claude" / "settings.json").read_text())
    assert claude["enableAllProjectMcpServers"] is False


def test_apply_backs_up_each_file_once(tmp_path: Path) -> None:
    env = fixable_home(tmp_path)
    original = (tmp_path / ".gitconfig").read_text()
    apply_all(env, stamp="s")
    assert (tmp_path / ".gitconfig.dontrun-s.bak").read_text() == original
    assert (tmp_path / ".claude" / "settings.json.dontrun-s.bak").is_file()
    # Files that didn't exist get no backup.
    assert not list((tmp_path / ".codex").glob("*.bak"))
    assert len(list(tmp_path.rglob("*.bak"))) == 5
    assert not list(tmp_path.rglob("*.tmp"))


def test_apply_is_idempotent(tmp_path: Path) -> None:
    env = fixable_home(tmp_path)
    apply_all(env, stamp="a")
    first = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    assert apply_all(env, stamp="b") == []
    second = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    assert first == second


def test_apply_follows_a_symlink(tmp_path: Path) -> None:
    dotfiles = tmp_path / "dotfiles" / "gitconfig"
    write(dotfiles, "[user]\n\tname = x\n")
    (tmp_path / ".gitconfig").symlink_to(dotfiles)
    apply_all(make_env(tmp_path, installed=()))
    assert (tmp_path / ".gitconfig").is_symlink()
    assert "hooksPath" in dotfiles.read_text()


def test_apply_writes_to_the_xdg_git_config(tmp_path: Path) -> None:
    write(tmp_path / ".config" / "git" / "config", "[user]\n\tname = x\n")
    apply_all(make_env(tmp_path, installed=()))
    assert not (tmp_path / ".gitconfig").exists()
    assert "bareRepository = explicit" in (tmp_path / ".config" / "git" / "config").read_text()


def test_apply_refuses_what_it_cant_edit(tmp_path: Path) -> None:
    settings = tmp_path / MAC_SUPPORT / "Code" / "User" / "settings.json"
    write(settings, '{"task": {"allowAutomaticTasks": "on"}}')
    write(tmp_path / ".claude" / "settings.json", '{"model": "x", // c\n}')
    env = make_env(tmp_path, installed=())
    checks = {c.setting.split()[0]: c for _, cs in harden.run(env) for c in cs or []}
    before = settings.read_text()
    with pytest.raises(harden.CantEditError):
        harden.apply_edit(checks["task.allowAutomaticTasks"].edits[0], "1", set())
    with pytest.raises(harden.CantEditError):
        harden.apply_edit(checks["dontrun"].edits[0], "1", set())
    assert settings.read_text() == before
    assert not list(tmp_path.rglob("*.bak"))


def test_apply_leaves_manual_fixes(tmp_path: Path) -> None:
    write(
        tmp_path / ".claude" / "settings.json",
        '{"permissions": {"defaultMode": "bypassPermissions"}}',
    )
    left = apply_all(make_env(tmp_path, installed=()))
    assert [c.setting for c in left] == ['permissions.defaultMode is not "bypassPermissions"']


def test_apply_skips_npm_set_in_the_environment(tmp_path: Path) -> None:
    env = make_env(tmp_path, environ={"NPM_CONFIG_IGNORE_SCRIPTS": "false"})
    left = apply_all(env)
    assert "ignore-scripts=true" in [c.setting for c in left]
    assert not (tmp_path / ".npmrc").exists()


def test_cli_apply_yes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    env = fixable_home(tmp_path)
    monkeypatch.setattr(Env, "current", lambda: env)
    assert cli.run(["harden", "--apply", "--yes"]) == 0
    out = capsys.readouterr().out
    assert "changed " in out and "backup: " in out
    assert "/hooks" in out
    last = out.splitlines()[-1]
    assert last.startswith("Changed ") and "missing" not in last and "risky" not in last


def test_cli_apply_asks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    env = fixable_home(tmp_path)
    monkeypatch.setattr(Env, "current", lambda: env)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    answers = iter(["y"] + ["n"] * 50)

    def answer(_prompt: str) -> str:
        return next(answers)

    monkeypatch.setattr("builtins.input", answer)
    before = (tmp_path / ".npmrc").read_text()
    assert cli.run(["harden", "--apply"]) == 1
    out = capsys.readouterr().out
    assert out.count("changed ") == 1
    assert "skipped" in out
    assert (tmp_path / ".npmrc").read_text() == before


def test_cli_apply_needs_a_terminal_or_yes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(Env, "current", lambda: make_env(tmp_path))
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    with pytest.raises(SystemExit) as raised:
        cli.run(["harden", "--apply"])
    assert raised.value.code == 3
    assert "--yes" in capsys.readouterr().err
    assert not list(tmp_path.iterdir())
    with pytest.raises(SystemExit):
        cli.run(["harden", "--yes"])


def test_apply_backs_up_only_files_that_existed(tmp_path: Path) -> None:
    apply_all(make_env(tmp_path, installed=()))
    assert "bareRepository" in (tmp_path / ".gitconfig").read_text()
    assert not list(tmp_path.rglob("*.bak"))
