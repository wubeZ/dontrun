"""Command runners in setup.py and conftest.py, however the file imports them."""

from pathlib import Path

import pytest
from conftest import Scan, rules, write_files

C, W = "critical", "warning"

TAIL = "from setuptools import setup\nsetup()\n"

# Each body calls a runner it imported in a different way. Defanged: `id` only.
RUNNERS: dict[str, str] = {
    "from subprocess import run": "from subprocess import run\nrun(['id'])\n",
    "from subprocess import call": "from subprocess import call\ncall(['id'])\n",
    "from subprocess import star": "from subprocess import *\ncheck_output(['id'])\n",
    "from subprocess import alias": "from subprocess import run as r\nr(['id'])\n",
    "from subprocess import list": "from subprocess import (\n    PIPE,\n    run,\n)\n"
    "run(['id'])\n",
    "from os import system": "from os import system\nsystem('id')\n",
    "from os import popen alias": "from os import popen as p\np('id')\n",
    "from os import star": "from os import *\nexecvp('id', ['id'])\n",
    "from os import spawn": "from os import spawnlp\nspawnlp(0, 'id', 'id')\n",
    "import os alias": "import os as o\no.system('id')\n",
    "backslash continued import": "from subprocess import PIPE, \\\n    run\nrun(['id'])\n",
    "import_module of subprocess": "import importlib\n"
    "importlib.import_module('subprocess').run(['id'])\n",
    "import_module of a computed name": "from importlib import import_module\n"
    "import_module('sub' + 'process').run(['id'])\n",
    "import_module alias": "from importlib import import_module as im\nim('os').system('id')\n",
    "__import__ of a computed name": "__import__('o' + 's').system('id')\n",
    "builtins.exec": "import builtins\nbuiltins.exec(open('id').read())\n",
    "exec": "exec(open('id').read())\n",
}

SOCKET_HOSTILE: dict[str, str] = {
    "import socket": "import socket\n",
    "socket.socket": "import socket\nsocket.socket().connect(('203.0.113.1', 80))\n",
    "socket.create_connection": (
        "import socket\nsocket.create_connection(('203.0.113.1', 80))\n"
    ),
    "from socket import": (
        "from socket import create_connection\ncreate_connection(('203.0.113.1', 80))\n"
    ),
    "import socket alias": "import socket as s\ns.socket()\n",
    "getattr socket": 'import socket\ngetattr(socket, "socket")()\n',
    "__import__ socket": '__import__("socket").create_connection(("203.0.113.1", 80))\n',
}

HARMLESS: dict[str, str] = {
    "import only": "from subprocess import run\n",
    "other names only": "from subprocess import PIPE\nrun_tests(PIPE)\n",
    "method with the same name": "from subprocess import run\nclass A:\n    def run(self): ...\n",
    "attribute call": "from subprocess import run\nself.run()\n",
    "runner name from another module": "from tasks import run\nrun()\n",
    "re.compile": "import re\n_version_re = re.compile(r'__version__\\s+=\\s+(.*)')\n",
    "a model's eval method": "model.eval()\n",
    "socket attribute wrap_socket": (
        "server.socket = context.wrap_socket(server.socket, server_side=True)\n"
    ),
    "import_module of a project module": "from importlib import import_module\n"
    "version = import_module('mypkg.version')\n",
    "import_module of a plugin name": "from importlib import import_module\n"
    "for name in PLUGINS:\n    import_module(f'mypkg.plugins.{name}')\n",
    "import_module of a settings variable": "import importlib\n"
    "settings = importlib.import_module(os.environ['DJANGO_SETTINGS_MODULE'])\n",
}


@pytest.mark.parametrize("case", RUNNERS)
def test_setup_py_runner_is_critical(case: str, tmp_path: Path, scan_json: Scan) -> None:
    files = {"setup.py": RUNNERS[case] + TAIL}
    _, report = scan_json(write_files(tmp_path, files))

    assert rules(report) == {(C, "setup-py", "setup.py")}
    (finding,) = report["findings"]
    assert "id" in finding["snippet"]


@pytest.mark.parametrize("case", RUNNERS)
def test_conftest_runner_is_critical(case: str, tmp_path: Path, scan_json: Scan) -> None:
    files = {"tests/conftest.py": RUNNERS[case], "README.md": "# demo\n"}
    _, report = scan_json(write_files(tmp_path, files))

    assert rules(report) == {(C, "conftest", "tests/conftest.py")}


@pytest.mark.parametrize("case", HARMLESS)
def test_setup_py_without_runner_call(case: str, tmp_path: Path, scan_json: Scan) -> None:
    files = {"setup.py": HARMLESS[case] + TAIL}
    _, report = scan_json(write_files(tmp_path, files))

    assert rules(report) == {(W, "setup-py", "setup.py")}


def test_conftest_socket_attribute_is_not_critical(tmp_path: Path, scan_json: Scan) -> None:
    files = {
        "tests/conftest.py": (
            "server.socket = context.wrap_socket(server.socket, server_side=True)\n"
        ),
        "README.md": "# demo\n",
    }
    _, report = scan_json(write_files(tmp_path, files))

    assert rules(report) == set()


@pytest.mark.parametrize("case", SOCKET_HOSTILE)
def test_setup_py_and_conftest_real_socket_use_is_critical(
    case: str, tmp_path: Path, scan_json: Scan
) -> None:
    setup_root = write_files(tmp_path / "s", {"setup.py": SOCKET_HOSTILE[case] + TAIL})
    _, setup_report = scan_json(setup_root)
    assert rules(setup_report) == {(C, "setup-py", "setup.py")}

    conftest_root = write_files(
        tmp_path / "c", {"tests/conftest.py": SOCKET_HOSTILE[case], "README.md": "# demo\n"}
    )
    _, conftest_report = scan_json(conftest_root)
    assert rules(conftest_report) == {(C, "conftest", "tests/conftest.py")}
