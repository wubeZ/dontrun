"""The scan page's bridge to dontrun, run inside Pyodide by worker.js.

It scans a zip held in memory, or a folder the worker mounts read-only,
with the same calls and limits as `dontrun path --json`, and adds the
explanation of each rule the page shows.
"""

import io
import json
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import Protocol

from dontrun import __version__
from dontrun.demo import build_zip
from dontrun.report import to_json
from dontrun.rules import RULES
from dontrun.scanner import ScanResult, scan_all
from dontrun.tree import DirTree, Limits, ZipTree

# Called before each git branch or tag with its number, from 1, and how
# many there are. The worker passes a function that posts it to the page.
Progress = Callable[[int, int], None]


class JsBytes(Protocol):
    """A JavaScript Uint8Array as Pyodide passes it to Python."""

    def to_bytes(self) -> bytes: ...


def scan(data: bytes | JsBytes, name: str, progress: Progress | None = None) -> str:
    # The worker passes a JavaScript Uint8Array, which Pyodide copies to bytes.
    raw = data if isinstance(data, bytes) else data.to_bytes()
    limits = Limits()
    try:
        tree = ZipTree(io.BytesIO(raw), limits, label=name)
    except zipfile.BadZipFile:
        return json.dumps({"error": "not-a-zip", "version": __version__})
    with tree:
        return _report(name, scan_all(tree, limits, on_ref=progress))


def scan_folder(path: str, name: str, progress: Progress | None = None) -> str:
    """Scan a folder the worker has mounted at `path`, labelled as `name`."""
    limits = Limits()
    with DirTree(Path(path), limits) as tree:
        return _report(name, scan_all(tree, limits, on_ref=progress))


def _report(name: str, result: ScanResult) -> str:
    doc = json.loads(to_json(name, result.findings, result.refs_scanned))
    doc["rules"] = {
        rule_id: {
            "title": RULES[rule_id].title,
            "why": RULES[rule_id].why,
            "fix": RULES[rule_id].fix,
        }
        for rule_id in sorted({f.rule_id for f in result.findings})
    }
    return json.dumps(doc)


def sample() -> str:
    """Scan dontrun's demo: a defanged copy of a real fake-interview repo."""
    return scan(build_zip().getvalue(), "sample-take-home.zip")


def version() -> str:
    return __version__
