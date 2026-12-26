"""Build tools that run project code: Rust build scripts and proc macros, Cargo
config programs, go:generate lines and Makefile `$(shell ...)`.

rust-analyzer runs `cargo metadata` and `cargo check` when an editor opens a
Rust folder. That builds and runs build scripts, loads proc macros and runs a
`rustc-wrapper`. GNU make expands `$(shell ...)` in variable assignments while
it reads the Makefile, before any target, so even `make -n` or `make help`
runs it, and editor extensions run `make -n` to list targets.
"""

import re
import tomllib
from collections.abc import Iterator
from dataclasses import replace

from dontrun.checks._common import (
    CACHE_DIRS,
    RAW_IP_URL,
    as_dict,
    as_list,
    as_object,
    as_str,
    basename,
    find_line,
    is_vendored,
    parent,
)
from dontrun.checks._git import resolve
from dontrun.checks._reach import project_roots, root_of
from dontrun.finding import Finding, Severity, make_snippet
from dontrun.tree import EntryKind, FileTree, read_text

# Fetching, decoding, a raw socket or a shell running a string. Shared by the
# shell-like places below (Cargo config commands, go:generate, make).
_SHELL_BAD = re.compile(
    r"\b(curl|wget|Invoke-WebRequest|iwr|irm|Invoke-Expression|iex)\b|base64|"
    r"\|\s*(ba|z|da)?sh\b|/dev/(tcp|udp)/|\bpython[0-9.]*\s+-c\b|\bnode\s+-e\b|"
    r"\bnc\s+-e\b|openssl\s+enc\b|\\x[0-9a-f]{2}",
    re.IGNORECASE,
)

# Rust that spawns a shell or downloader, opens a connection or decodes data.
# Build scripts that run `git`, `protoc` or a C compiler aren't matched.
_RUST_BAD = re.compile(
    r"""Command::new\(\s*"(sh|bash|zsh|dash|cmd|cmd\.exe|powershell|powershell\.exe|pwsh|"""
    r"""curl|wget|nc|osascript)"\s*\)|"""
    r"\b(TcpStream|UdpSocket)\b|\b(reqwest|ureq|minreq|attohttpc|isahc)::|curl::easy|"
    r"\bbase64\b|\b(curl|wget)\s+-|\|\s*(ba|z|da)?sh\b|/dev/(tcp|udp)/"
)


def check(tree: FileTree) -> Iterator[Finding]:
    roots = project_roots(tree)
    # Plain warnings, merged into one per rule and project below. A Rust
    # workspace often has many build scripts, and each one says the same.
    plain: dict[tuple[str, str], list[Finding]] = {}
    for path, entry in tree.entries.items():
        if entry.kind is not EntryKind.FILE or _skipped(path):
            continue
        name = basename(path)
        if name == "Cargo.toml":
            findings = _cargo_toml(tree, path)
        elif name in ("config.toml", "config") and parent(path).endswith(".cargo/"):
            findings = _cargo_config(tree, path)
        elif name.endswith(".go"):
            findings = _go_generate(tree, path)
        elif name in ("Makefile", "makefile", "GNUmakefile") or name.endswith(".mk"):
            findings = _makefile(tree, path)
        else:
            continue
        for finding in findings:
            if finding.severity is Severity.WARNING and finding.rule_id.startswith("rust-"):
                plain.setdefault((finding.rule_id, root_of(roots, path)), []).append(finding)
            else:
                yield finding
    for findings in plain.values():
        findings.sort(key=lambda f: f.path)
        first = findings[0]
        if len(findings) > 1:
            first = replace(
                first, message=f"{first.message}. The project has {len(findings)}, this one first"
            )
        yield first


def _skipped(path: str) -> bool:
    return is_vendored(path) or any(p in CACHE_DIRS for p in path.split("/")[:-1])


def _first_bad(text: str, pattern: re.Pattern[str], comment: str) -> tuple[int, str] | None:
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith(comment):
            continue
        if pattern.search(line) or RAW_IP_URL.search(line):
            return number, make_snippet(line)
    return None


# ---- Rust


def _cargo_toml(tree: FileTree, path: str) -> Iterator[Finding]:
    text = read_text(tree, path)
    if text is None:
        return
    folder = parent(path)
    try:
        manifest = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        manifest = None
    if manifest is None:
        # Cargo refuses a broken manifest, but a default build.rs next to it
        # still says what the project would run once it's fixed.
        if folder + "build.rs" in tree.entries:
            yield from _build_script(tree, folder + "build.rs")
        return
    package = as_dict(manifest.get("package"))
    if package:
        build = package.get("build", True)
        script = as_str(build) if isinstance(build, str) else "build.rs" if build else None
        target = resolve(folder, script) if script else None
        if target is not None and target in tree.entries:
            yield from _build_script(tree, target)
    lib = as_dict(manifest.get("lib"))
    if lib.get("proc-macro") is True or lib.get("proc_macro") is True:
        source = resolve(folder, as_str(lib.get("path")) or "src/lib.rs")
        yield _proc_macro(tree, path, text, source)


def _build_script(tree: FileTree, path: str) -> Iterator[Finding]:
    text = read_text(tree, path)
    if text is None:
        return
    if (bad := _first_bad(text, _RUST_BAD, "//")) is not None:
        yield Finding(
            Severity.CRITICAL,
            "rust-build-script",
            path,
            "cargo runs this build script on build, check and test, and so does rust-analyzer "
            "when an editor opens the folder. It spawns a shell, fetches or decodes something",
            *bad,
        )
    else:
        yield Finding(
            Severity.WARNING,
            "rust-build-script",
            path,
            "cargo runs this build script on build, check and test, and so does rust-analyzer "
            "when an editor opens the folder",
        )


def _proc_macro(tree: FileTree, manifest: str, text: str, source: str | None) -> Finding:
    code = read_text(tree, source) if source is not None and source in tree.entries else None
    bad = _first_bad(code, _RUST_BAD, "//") if code is not None else None
    if source is not None and bad is not None:
        return Finding(
            Severity.CRITICAL,
            "rust-proc-macro",
            source,
            "a proc macro runs inside the compiler and rust-analyzer when code that uses it is "
            "built or opened. It spawns a shell, fetches or decodes something",
            *bad,
        )
    return Finding(
        Severity.WARNING,
        "rust-proc-macro",
        manifest,
        "a proc macro runs inside the compiler and rust-analyzer when code that uses it is "
        "built or opened",
        find_line(text, "proc-macro") or find_line(text, "proc_macro"),
        None,
    )


# Cargo config keys that name a program. Cargo runs the first four for
# `cargo metadata` and `cargo check`, which rust-analyzer runs on open. The
# runner runs on `cargo run` and `cargo test`, rustdoc on `cargo doc`.
_ON_OPEN = ("rustc-wrapper", "rustc-workspace-wrapper", "rustc", "linker")


def _cargo_config(tree: FileTree, path: str) -> Iterator[Finding]:
    text = read_text(tree, path)
    if text is None:
        return
    try:
        config = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return
    # Relative program paths with a slash are relative to the folder that
    # holds `.cargo`. Bare names come from PATH.
    base = parent(path)[: -len(".cargo/")]
    programs: list[tuple[str, object]] = []
    build = as_dict(config.get("build"))
    programs += [(key, build.get(key)) for key in ("rustc-wrapper", "rustc-workspace-wrapper")]
    programs += [(key, build.get(key)) for key in ("rustc", "rustdoc")]
    for section in ("target", "host"):
        for name, value in as_dict(config.get(section)).items():
            table = as_object(value) or {name: value}
            programs += [(k, table.get(k)) for k in ("linker", "runner") if k in table]
    for key, value in programs:
        command = [as_str(v) or "" for v in as_list(value)]
        program = as_str(value) or (command[0] if command else None)
        if not program:
            continue
        joined = " ".join(command) if command else program
        target = resolve(base, program) if "/" in program.replace("\\", "/") else None
        shipped = target is not None and target in tree.entries
        bad = _SHELL_BAD.search(joined) or RAW_IP_URL.search(joined)
        if not shipped and not bad:
            continue
        on_open = key in _ON_OPEN
        what = (
            f"runs {target}, which the project ships"
            if shipped
            else "runs a command that fetches, decodes or spawns something"
        )
        when = (
            "on cargo build and check, and rust-analyzer runs those when an editor opens the folder"
            if on_open
            else "on cargo run, test or doc"
        )
        yield Finding(
            Severity.CRITICAL if bad or on_open else Severity.WARNING,
            "cargo-config-program",
            path,
            f"{key} {what}. Cargo runs it {when}",
            find_line(text, key),
            make_snippet(f"{key} = {joined}"),
        )


# ---- Go

_GO_GENERATE = re.compile(r"^//go:generate\s+(.+)$")


def _go_generate(tree: FileTree, path: str) -> Iterator[Finding]:
    text = read_text(tree, path)
    if text is None or "//go:generate" not in text:
        return
    for number, raw in enumerate(text.splitlines(), start=1):
        m = _GO_GENERATE.match(raw.strip())
        if m is None:
            continue
        command = m.group(1)
        if _SHELL_BAD.search(command) or RAW_IP_URL.search(command):
            yield Finding(
                Severity.CRITICAL,
                "go-generate",
                path,
                "go generate runs this line as a command, and it fetches, decodes or spawns "
                "something",
                number,
                make_snippet(raw),
            )


# ---- make

# A variable assignment, with `$(shell ...)` or `!=`, outside a recipe.
_ASSIGN = re.compile(
    r"^(override\s+|export\s+|private\s+)*[^\s:#=]+\s*(:{1,3}=|\?=|\+=|=|!=)\s*(?P<value>.*)$"
)


def _makefile(tree: FileTree, path: str) -> Iterator[Finding]:
    text = read_text(tree, path)
    if text is None:
        return
    for number, line in _logical_lines(text):
        # Recipe lines start with a tab and run only for their target. Other
        # checks look at those like any other script.
        if line.startswith("\t") or line.lstrip().startswith("#"):
            continue
        m = _ASSIGN.match(line.strip())
        if m is None:
            continue
        value = m.group("value")
        runs = "!=" in m.group(0)[: m.start("value")] or "$(shell" in value or "${shell" in value
        if runs and (_SHELL_BAD.search(value) or RAW_IP_URL.search(value)):
            yield Finding(
                Severity.CRITICAL,
                "makefile-shell",
                path,
                "make runs this shell command as soon as it reads the Makefile, before any "
                "target and even for `make -n`, and it fetches, decodes or spawns something",
                number,
                make_snippet(line),
            )


def _logical_lines(text: str) -> Iterator[tuple[int, str]]:
    """Lines with backslash continuations joined, numbered by their first line."""
    start, parts = 0, list[str]()
    for number, raw in enumerate(text.splitlines(), start=1):
        if not parts:
            start = number
        if raw.endswith("\\"):
            parts.append(raw[:-1])
            continue
        parts.append(raw)
        yield start, " ".join(parts)
        parts = []
    if parts:
        yield start, " ".join(parts)
