"""The GitHub Action: action.yml, its launcher and its pinned dependencies."""

import re
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent


def test_action_requirements_are_current() -> None:
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        from update_action_requirements import requirements  # pyright: ignore[reportMissingImports, reportUnknownVariableType]
    finally:
        sys.path.pop(0)
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    expected: str = requirements(lock)  # pyright: ignore[reportUnknownVariableType]
    assert (ROOT / "action" / "requirements.txt").read_text(encoding="utf-8") == expected, (
        "run: uv run python scripts/update_action_requirements.py"
    )


def test_launcher_ignores_modules_in_the_current_folder(tmp_path: Path) -> None:
    # The action runs from a folder a pull request could fill. A planted
    # dontrun package there must not be imported.
    planted = tmp_path / "dontrun"
    planted.mkdir()
    marker = tmp_path / "ran"
    (planted / "__init__.py").write_text(f"open({str(marker)!r}, 'w').close()\n")
    (planted / "cli.py").write_text(f"open({str(marker)!r}, 'w').close()\n")

    out = subprocess.run(  # noqa: S603
        [sys.executable, "-I", str(ROOT / "action" / "run.py"), "--version"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=True,
    )

    assert out.stdout.startswith("dontrun ")
    assert not marker.exists()


def test_version_from_a_source_checkout(monkeypatch: pytest.MonkeyPatch) -> None:
    import importlib.metadata

    import dontrun

    def missing(name: str) -> str:
        raise importlib.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(dontrun, "version", missing)
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))

    assert dontrun._version() == pyproject["project"]["version"]  # pyright: ignore[reportPrivateUsage]


ACTION = (ROOT / "action.yml").read_text(encoding="utf-8")
WORKFLOWS = [ACTION] + [p.read_text() for p in (ROOT / ".github" / "workflows").glob("*.yml")]


def test_action_pins_every_action_by_sha() -> None:
    uses = re.findall(r"^\s*(?:- )?uses: (\S+)(.*)$", ACTION, re.MULTILINE)
    assert uses
    for target, comment in uses:
        assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", target), target
        assert re.fullmatch(r" # v\d+\.\d+\.\d+", comment), comment


def test_action_run_blocks_take_inputs_only_through_env() -> None:
    # ${{ }} inside a script is pasted in before bash parses it, so an input
    # or a pull request title could become a command.
    lines = ACTION.splitlines()
    for i, line in enumerate(lines):
        if not line.strip().startswith("run:"):
            continue
        indent = len(line) - len(line.lstrip())
        block = [line]
        for following in lines[i + 1 :]:
            if following.strip() and len(following) - len(following.lstrip()) <= indent:
                break
            block.append(following)
        assert "${{" not in "\n".join(block), block


def test_action_refuses_other_events() -> None:
    assert '[ "$EVENT" != pull_request ]' in ACTION
    assert "pull_request_target" not in "".join(
        line for line in ACTION.splitlines() if not line.lstrip().startswith("#")
    )
    for text in WORKFLOWS:
        assert not re.search(r"^\s*pull_request_target", text, re.MULTILINE)
