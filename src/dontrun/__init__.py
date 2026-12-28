"""dontrun: find code that runs on its own in a folder or zip, without running it."""

import tomllib
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path


def _version() -> str:
    try:
        return version("dontrun")
    except PackageNotFoundError:
        # Run from a source checkout without installing it, as the GitHub
        # Action does. The version is in the checkout's pyproject.toml.
        pyproject = Path(__file__).resolve().parents[2] / "pyproject.toml"
        return str(tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"]["version"])


__version__ = _version()
