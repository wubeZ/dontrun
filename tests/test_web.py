"""web/scan.py, the bridge the in-browser scan page runs in Pyodide."""

import importlib.util
import json
import zipfile
from pathlib import Path
from types import ModuleType
from typing import Any

from conftest import Scan

from dontrun.demo import build_zip

SCAN_PY = Path(__file__).resolve().parent.parent / "web" / "scan.py"


def load_bridge() -> ModuleType:
    spec = importlib.util.spec_from_file_location("dontrun_web", SCAN_PY)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def page_scan(tmp_path: Path, data: bytes, name: str) -> dict[str, Any]:
    """Scan a zip the way the page does: from a file the worker mounted."""
    zip_path = tmp_path / "mounted" / "project.zip"
    zip_path.parent.mkdir(exist_ok=True)
    zip_path.write_bytes(data)
    result: dict[str, Any] = json.loads(load_bridge().scan(str(zip_path), name))
    return result


def test_page_finds_what_the_cli_finds(tmp_path: Path, scan_json: Scan) -> None:
    data = build_zip().getvalue()
    zip_path = tmp_path / "Python.zip"
    zip_path.write_bytes(data)
    _, cli = scan_json(zip_path)

    page = page_scan(tmp_path, data, "Python.zip")

    assert page["findings"] == cli["findings"]
    assert page["summary"] == cli["summary"]
    assert page["verdict"] == cli["verdict"] == "critical"
    assert page["refs_scanned"] == cli["refs_scanned"]


def test_page_explains_each_rule_it_reports(tmp_path: Path) -> None:
    page = page_scan(tmp_path, build_zip().getvalue(), "Python.zip")

    reported = {f["rule_id"] for f in page["findings"]}
    assert reported
    assert set(page["rules"]) == reported
    for rule in page["rules"].values():
        assert rule["title"]
        assert rule["why"]
        assert rule["fix"]


def test_page_reports_a_file_that_is_not_a_zip(tmp_path: Path) -> None:
    page = page_scan(tmp_path, b"just text\n", "lure.zip")

    assert page["error"] == "not-a-zip"


def test_page_scans_the_sample() -> None:
    page = json.loads(load_bridge().sample())

    assert page["target"] == "sample-take-home.zip"
    assert page["summary"]["critical"] > 0


def test_page_finds_what_the_cli_finds_in_a_folder(tmp_path: Path, scan_json: Scan) -> None:
    folder = tmp_path / "take-home"
    with zipfile.ZipFile(build_zip()) as zf:
        zf.extractall(folder)
    _, cli = scan_json(folder)

    page = json.loads(load_bridge().scan_folder(str(folder), "take-home"))

    assert page["target"] == "take-home"
    assert page["findings"] == cli["findings"]
    assert page["refs_scanned"] == cli["refs_scanned"]
    assert set(page["rules"]) == {f["rule_id"] for f in page["findings"]}


def test_page_reports_each_branch_it_scans(tmp_path: Path) -> None:
    zip_path = tmp_path / "project.zip"
    zip_path.write_bytes(build_zip().getvalue())
    reports: list[tuple[int, int]] = []

    def report(number: int, total: int) -> None:
        reports.append((number, total))

    load_bridge().scan(str(zip_path), "Python.zip", report)

    assert reports == [(1, 2), (2, 2)]


def test_page_reports_a_zip_the_browser_refused_to_read(tmp_path: Path) -> None:
    """worker.js raises an OSError when the zip changed after it was picked."""
    page = json.loads(load_bridge().scan(str(tmp_path / "gone.zip"), "lure.zip"))

    assert page["error"] == "unreadable"
