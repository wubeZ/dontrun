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


def page_scan(data: bytes, name: str) -> dict[str, Any]:
    result: dict[str, Any] = json.loads(load_bridge().scan(data, name))
    return result


def test_page_finds_what_the_cli_finds(tmp_path: Path, scan_json: Scan) -> None:
    data = build_zip().getvalue()
    zip_path = tmp_path / "Python.zip"
    zip_path.write_bytes(data)
    _, cli = scan_json(zip_path)

    page = page_scan(data, "Python.zip")

    assert page["findings"] == cli["findings"]
    assert page["summary"] == cli["summary"]
    assert page["refs_scanned"] == cli["refs_scanned"]


def test_page_explains_each_rule_it_reports() -> None:
    page = page_scan(build_zip().getvalue(), "Python.zip")

    reported = {f["rule_id"] for f in page["findings"]}
    assert reported
    assert set(page["rules"]) == reported
    for rule in page["rules"].values():
        assert rule["title"]
        assert rule["why"]
        assert rule["fix"]


def test_page_reports_a_file_that_is_not_a_zip() -> None:
    page = page_scan(b"just text\n", "lure.zip")

    assert page["error"] == "not-a-zip"


def test_page_accepts_a_javascript_byte_array() -> None:
    """Pyodide hands the bridge a JsProxy with to_bytes(), not bytes."""

    class FakeUint8Array:
        def __init__(self, data: bytes) -> None:
            self._data = data

        def to_bytes(self) -> bytes:
            return self._data

    bridge = load_bridge()
    page = json.loads(bridge.scan(FakeUint8Array(build_zip().getvalue()), "Python.zip"))

    assert page["summary"]["critical"] > 0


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


def test_page_reports_each_branch_it_scans() -> None:
    data = build_zip().getvalue()
    reports: list[tuple[int, int]] = []

    def report(number: int, total: int) -> None:
        reports.append((number, total))

    page = json.loads(load_bridge().scan(data, "Python.zip", report))

    assert page["findings"] == page_scan(data, "Python.zip")["findings"]
    assert reports == [(1, 2), (2, 2)]
