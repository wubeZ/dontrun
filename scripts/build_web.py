"""Build the in-browser scan page into a folder that GitHub Pages serves.

Run it from the repo root:

    uv run python scripts/build_web.py _site

It copies `web/`, builds the dontrun wheel from this checkout, downloads the
dulwich wheel that `uv.lock` pins, and downloads Pyodide from the npm
registry. It checks both downloads against a SHA-256 hash, so the page only
ever serves files this repo names. The page loads nothing from other sites.

To try the page, serve the folder over HTTP, for example with
`python -m http.server -d _site`. Browsers don't run the page's worker from
a `file://` URL.
"""

import hashlib
import io
import json
import shutil
import subprocess
import sys
import tarfile
import tomllib
import urllib.request
from pathlib import Path
from typing import Any, cast

ROOT = Path(__file__).resolve().parent.parent

PYODIDE_VERSION = "314.0.8"
PYODIDE_URL = f"https://registry.npmjs.org/pyodide/-/pyodide-{PYODIDE_VERSION}.tgz"
PYODIDE_SHA256 = "9a52704e0ae5b07aaacb8e4fed9f1658e8024694a078695ea45ac79dee4cefcb"
# The files Pyodide loads at startup. The rest of the npm package is source
# maps, type definitions and a demo console.
PYODIDE_FILES = (
    "pyodide.mjs",
    "pyodide.asm.mjs",
    "pyodide.asm.wasm",
    "python_stdlib.zip",
    "pyodide-lock.json",
    "package.json",
)


def download(url: str, sha256: str) -> bytes:
    if not url.startswith("https://"):
        raise SystemExit(f"refusing to download {url}: not https")
    with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310 (https checked above)
        data = cast(bytes, response.read())
    digest = hashlib.sha256(data).hexdigest()
    if digest != sha256:
        raise SystemExit(f"{url} has SHA-256 {digest}, expected {sha256}")
    return data


def dulwich_wheel() -> tuple[str, str]:
    """The URL and SHA-256 of the pure Python dulwich wheel in uv.lock."""
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    packages = cast(list[dict[str, Any]], lock["package"])
    (dulwich,) = [p for p in packages if p["name"] == "dulwich"]
    wheels = cast(list[dict[str, str]], dulwich.get("wheels", []))
    for wheel in wheels:
        if wheel["url"].endswith("-py3-none-any.whl"):
            return wheel["url"], wheel["hash"].removeprefix("sha256:")
    raise SystemExit("uv.lock has no pure Python dulwich wheel")


def build(out: Path) -> None:
    if out.exists():
        shutil.rmtree(out)
    # Running the tests leaves a __pycache__ in web/, which the page never needs.
    shutil.copytree(ROOT / "web", out, ignore=shutil.ignore_patterns("__pycache__"))

    wheels = out / "wheels"
    wheels.mkdir()
    subprocess.run(  # noqa: S603
        ["uv", "build", "--wheel", "--out-dir", str(wheels), str(ROOT)],  # noqa: S607
        check=True,
    )
    for extra in wheels.glob(".gitignore"):
        extra.unlink()
    url, sha256 = dulwich_wheel()
    (wheels / url.rsplit("/", 1)[1]).write_bytes(download(url, sha256))
    names = sorted(p.name for p in wheels.glob("*.whl"))
    (wheels / "manifest.json").write_text(json.dumps({"wheels": names}) + "\n", encoding="utf-8")

    pyodide = out / "pyodide"
    pyodide.mkdir()
    archive = download(PYODIDE_URL, PYODIDE_SHA256)
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        for name in PYODIDE_FILES:
            member = tar.extractfile(f"package/{name}")
            if member is None:
                raise SystemExit(f"Pyodide {PYODIDE_VERSION} has no {name}")
            (pyodide / name).write_bytes(member.read())

    print(f"built {out} with {', '.join(names)} and Pyodide {PYODIDE_VERSION}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: build_web.py OUTPUT_FOLDER")
    build(Path(sys.argv[1]))
