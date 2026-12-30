"""Build tools that run project code: Rust build scripts and proc macros, Cargo
config programs, go:generate lines, Makefile `$(shell ...)`, Gradle scripts and
its wrapper, Maven plugins, wrapper and `.mvn` config, and MSBuild commands and
inline tasks.

rust-analyzer runs `cargo metadata` and `cargo check` when an editor opens a
Rust folder. That builds and runs build scripts, loads proc macros and runs a
`rustc-wrapper`. GNU make expands `$(shell ...)` in variable assignments while
it reads the Makefile, before any target, so even `make -n` or `make help`
runs it, and editor extensions run `make -n` to list targets. IntelliJ and
Android Studio run a Gradle project's scripts when they sync it on open, with
the Gradle the wrapper downloads. IntelliJ imports a Maven project on open with
the Maven its wrapper names, and Maven runs plugins such as exec and antrun on
`mvn compile` or `mvn package`. Visual Studio and Rider run MSBuild targets in
design-time builds when they load a project.

Gradle, Maven and MSBuild files often download a tool or decode a signing key into a
file, so only decoded text piped into a shell and similar loader shapes count.
"""

import bisect
import html
import ipaddress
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
        elif name.endswith((".gradle", ".gradle.kts")) or _in_gradle_build_logic(path):
            findings = _gradle_script(tree, path)
        elif name == "gradle-wrapper.properties":
            findings = _gradle_wrapper(tree, path)
        elif name == "pom.xml":
            findings = _maven_pom(tree, path)
        elif name == "maven-wrapper.properties":
            findings = _maven_wrapper(tree, path)
        elif name in ("jvm.config", "maven.config") and parent(path).endswith(".mvn/"):
            findings = _maven_config(tree, path)
        elif name.lower().endswith(_MSBUILD_EXT):
            findings = _msbuild(tree, path)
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


# ---- Gradle, Maven and MSBuild

# Decoded text piped into a shell, a reverse shell, and Windows loaders. A
# build that decodes a keystore into a file or downloads a tool doesn't match.
_DECODE = re.compile(
    r"\bbase64\s+(-d|-D|--decode)\b|\bxxd\b[^|;]{0,200}\s-[a-z]*r|"
    r"\bopenssl\s+(enc|base64)\b[^|;]{0,200}\s-d\b|\bbase32\s+(-d|--decode)\b",
    re.IGNORECASE,
)
_PIPE_SHELL = re.compile(r"\|\s*(ba|z|da)?sh\b")
_LOADER = re.compile(
    r"/dev/(tcp|udp)/|\bnc(at)?\s+(-\w*\s+)*-e\b|\bInvoke-Expression\b|\biex\s*[(\s]|"
    r"DownloadString\s*\(|FromBase64String\s*\(|"
    r"\b(powershell|pwsh)(\.exe)?\b[^|;]{0,200}\s-(e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}|"
    r"\bmshta(\.exe)?\s|\bcertutil(\.exe)?\b[^|;]{0,200}-(urlcache|decode)\b|"
    r"\bbitsadmin(\.exe)?\b[^|;]{0,200}/transfer\b|\bregsvr32(\.exe)?\b[^|;]{0,200}/i:\s*https?:",
    re.IGNORECASE,
)
_PUBLIC_IP_URL = re.compile(r"\b[a-z][\w+.-]*://(\d{1,3}(?:\.\d{1,3}){3})\b", re.IGNORECASE)


def _loader_shape(line: str) -> bool:
    """True when a command decodes text into a shell, opens a reverse shell or
    uses a download-and-run loader, or fetches from a public IP address."""
    if _DECODE.search(line) and _PIPE_SHELL.search(line):
        return True
    if _LOADER.search(line):
        return True
    for m in _PUBLIC_IP_URL.finditer(line):
        try:
            if ipaddress.ip_address(m.group(1)).is_global:
                return True
        except ValueError:
            continue
    return False


# Groovy and Kotlin that run what a URL returns.
_URL_RUN = re.compile(
    r"\bURL\s*\([^)]{0,500}\)\s*\.\s*(text|readText\s*\(\s*\)|openStream\s*\(\s*\))"
    r".{0,200}(\.execute\s*\(|\bevaluate\s*\(|\bEval\.\w+\s*\(|\bGroovyShell\b)"
)
_GRADLE_LOGIC_DIRS = ("buildSrc/", "build-logic/")
_GRADLE_LOGIC_EXT = (".gradle", ".kts", ".kt", ".groovy", ".java")


def _in_gradle_build_logic(path: str) -> bool:
    # buildSrc and an included build-logic build are compiled and run when
    # Gradle configures the project, like the build scripts themselves.
    parts = f"/{path}"
    return path.endswith(_GRADLE_LOGIC_EXT) and any(f"/{d}" in parts for d in _GRADLE_LOGIC_DIRS)


_REMOTE_APPLY = re.compile(
    r"""\bapply\s*\(?\s*from\s*[:=]\s*\(?\s*(?:uri\s*\()?\s*["'](https?://[^"']+)["']""",
)


def _gradle_script(tree: FileTree, path: str) -> Iterator[Finding]:
    text = read_text(tree, path)
    if text is None:
        return
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith(("//", "/*", "*")):
            continue
        if _loader_shape(line) or _URL_RUN.search(line):
            yield Finding(
                Severity.CRITICAL,
                "gradle-script",
                path,
                "Gradle runs this script when an IDE such as IntelliJ or Android Studio syncs "
                "the project, and it decodes text into a shell or runs what it downloads",
                number,
                make_snippet(raw),
            )
            return
    for number, raw in enumerate(text.splitlines(), start=1):
        if raw.strip().startswith(("//", "/*", "*")):
            continue
        m = _REMOTE_APPLY.search(raw)
        if m is None:
            continue
        url = m.group(1)
        risky = url.lower().startswith("http:") or _loader_shape(url)
        yield Finding(
            Severity.CRITICAL if risky else Severity.WARNING,
            "gradle-remote-script",
            path,
            "Gradle downloads this script and runs it when an IDE syncs the project"
            + ("; the URL is plain HTTP or a raw IP address" if risky else ""),
            number,
            make_snippet(raw),
        )
        return


# Gradle's own hosts and the mirrors many projects use.
_GRADLE_HOSTS = frozenset(
    {
        "services.gradle.org", "downloads.gradle.org", "downloads.gradle-dn.com",
        "repo.gradle.org", "mirrors.cloud.tencent.com", "mirrors.tencent.com",
        "mirrors.aliyun.com", "mirrors.huaweicloud.com", "repo.huaweicloud.com",
        "cache-redirector.jetbrains.com",
    }
)  # fmt: skip
_WRAPPER_URL = re.compile(r"^\s*(distributionUrl|wrapperUrl)\s*[=:]\s*(.+?)\s*$")


def _gradle_wrapper(tree: FileTree, path: str) -> Iterator[Finding]:
    return _wrapper(
        tree,
        path,
        "gradle-wrapper-url",
        {"distributionUrl": "a Gradle distribution"},
        _GRADLE_HOSTS,
        "the Gradle wrapper",
        "IDEs use it to sync the project when it opens",
    )


# Maven Central, Apache's download hosts, Google's Maven Central mirror and
# other common mirrors.
_MAVEN_HOSTS = frozenset(
    {
        "repo.maven.apache.org", "repo1.maven.org", "insecure.repo1.maven.org",
        "repository.apache.org", "archive.apache.org", "dlcdn.apache.org",
        "downloads.apache.org", "maven.aliyun.com", "mirrors.aliyun.com",
        "mirrors.cloud.tencent.com", "mirrors.tencent.com", "repo.huaweicloud.com",
        "mirrors.huaweicloud.com", "cache-redirector.jetbrains.com",
        "maven-central.storage-download.googleapis.com",
    }
)  # fmt: skip


def _maven_wrapper(tree: FileTree, path: str) -> Iterator[Finding]:
    return _wrapper(
        tree,
        path,
        "maven-wrapper-url",
        {"distributionUrl": "a Maven distribution", "wrapperUrl": "the wrapper jar"},
        _MAVEN_HOSTS,
        "the Maven wrapper",
        "IntelliJ uses it to import the project when it opens",
    )


def _wrapper(
    tree: FileTree,
    path: str,
    rule: str,
    keys: dict[str, str],
    hosts: frozenset[str],
    tool: str,
    on_open: str,
) -> Iterator[Finding]:
    text = read_text(tree, path)
    if text is None:
        return
    for number, raw in enumerate(text.splitlines(), start=1):
        m = _WRAPPER_URL.match(raw)
        if m is None or m.group(1) not in keys:
            continue
        what = keys[m.group(1)]
        url = m.group(2).replace("\\:", ":").replace("\\=", "=")
        scheme, sep, rest = url.partition("://")
        if not sep:
            # A relative URL is resolved against the properties file's folder.
            target = resolve(parent(path), url.removeprefix("file:"))
            if target is not None and target in tree.entries:
                yield Finding(
                    Severity.CRITICAL,
                    rule,
                    path,
                    f"{tool} runs {what} the project ships, and {on_open}",
                    number,
                    make_snippet(raw),
                )
                return
            continue
        host = rest.split("/", 1)[0].split("@")[-1].split(":")[0].lower()
        if scheme.lower() not in ("http", "https") or host in hosts:
            continue
        risky = scheme.lower() == "http" or _loader_shape(url)
        yield Finding(
            Severity.CRITICAL if risky else Severity.WARNING,
            rule,
            path,
            f"{tool} downloads and runs {what} from {host}, and {on_open}"
            + ("; the URL is plain HTTP or a raw IP address" if risky else ""),
            number,
            make_snippet(raw),
        )
        return


_PLUGIN_OPEN = re.compile(r"<plugin\b[^>]{0,200}>")
_PLUGIN_CLOSE = re.compile(r"</plugin\s*>")


def _maven_pom(tree: FileTree, path: str) -> Iterator[Finding]:
    text = read_text(tree, path)
    if text is None:
        return
    text = _blank_xml_comments(text)
    for start, body in _bodies(text, _PLUGIN_OPEN, _PLUGIN_CLOSE):
        for offset, raw in enumerate(body.split("\n")):
            line = html.unescape(raw)
            if _loader_shape(line) or _URL_RUN.search(line):
                yield Finding(
                    Severity.CRITICAL,
                    "maven-plugin-command",
                    path,
                    "Maven runs this plugin when the project builds, such as with mvn compile "
                    "or mvn package, and it decodes text into a shell or runs what it downloads",
                    text.count("\n", 0, start) + offset + 1,
                    make_snippet(line),
                )
                return


def _blank_xml_comments(text: str) -> str:
    """Drop `<!-- -->` comments but keep their newlines, so line numbers hold."""
    out: list[str] = []
    pos = 0
    while (open_at := text.find("<!--", pos)) != -1:
        close_at = text.find("-->", open_at + 4)
        end = len(text) if close_at == -1 else close_at + 3
        out.append(text[pos:open_at])
        out.append("\n" * text.count("\n", open_at, end))
        pos = end
    out.append(text[pos:])
    return "".join(out)


# A Java agent in jvm.config, or a core extension jar in maven.config, that
# Maven loads every time it runs.
_MAVEN_JAR = re.compile(r"-(?:javaagent|agentpath):([^=\s]+)|-Dmaven\.ext\.class\.path=(\S+)")
_PROJECT_DIR = ("${maven.multiModuleProjectDirectory}/", "${session.rootDirectory}/")


def _maven_config(tree: FileTree, path: str) -> Iterator[Finding]:
    text = read_text(tree, path)
    if text is None:
        return
    project = path.rsplit(".mvn/", 1)[0]
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if _loader_shape(line):
            yield Finding(
                Severity.CRITICAL,
                "maven-config",
                path,
                "Maven reads this file every time it runs, including through mvnw, and this "
                "option decodes text into a shell or downloads and runs something",
                number,
                make_snippet(raw),
            )
            return
        for m in _MAVEN_JAR.finditer(line):
            values = [m.group(1)] if m.group(1) else re.split(r"[:;]", m.group(2))
            for value in values:
                value = value.strip("\"'")
                for prefix in _PROJECT_DIR:
                    value = value.removeprefix(prefix)
                target = resolve(project, value)
                if target is not None and target in tree.entries:
                    yield Finding(
                        Severity.WARNING,
                        "maven-config",
                        path,
                        f"Maven loads {target} from the project every time it runs, including "
                        "through mvnw, so the jar's code runs with every build",
                        number,
                        make_snippet(raw),
                    )
                    return


_MSBUILD_EXT = (".csproj", ".vbproj", ".fsproj", ".vcxproj", ".proj", ".props", ".targets")
_EXEC_COMMAND = re.compile(r"""<Exec\b[^>]{0,1000}?\bCommand\s*=\s*(?:"([^"]*)"|'([^']*)')""", re.I)
_EVENT_OPEN = re.compile(r"<(?:PreBuildEvent|PostBuildEvent)\b[^>]{0,2000}>", re.I)
_EVENT_CLOSE = re.compile(r"</(?:PreBuildEvent|PostBuildEvent)\s*>", re.I)
_TASK_OPEN = re.compile(
    r"""<UsingTask\b[^>]{0,2000}?TaskFactory\s*=\s*["'](?:Roslyn)?CodeTaskFactory["'][^>]{0,2000}>""",
    re.I,
)
_TASK_CLOSE = re.compile(r"</UsingTask\s*>", re.I)


def _bodies(
    text: str, opening: re.Pattern[str], closing: re.Pattern[str]
) -> Iterator[tuple[int, str]]:
    """(start, text) of each element body, matched to the next closing tag.

    The closing tags are found once, so a file full of unclosed tags still
    takes linear time.
    """
    ends = [m.start() for m in closing.finditer(text)]
    for m in opening.finditer(text):
        k = bisect.bisect_left(ends, m.end())
        if k < len(ends):
            yield m.end(), text[m.end() : ends[k]]


_TASK_FETCH = re.compile(
    r"\b(WebClient|HttpClient|WebRequest|TcpClient)\b|Download(String|Data|File)\w*\s*\(|"
    r"FromBase64String\s*\("
)
_TASK_RUN = re.compile(
    r"\bProcess\.Start\s*\(|\bAssembly\.(Load|LoadFrom|LoadFile|UnsafeLoadFrom)\s*\(|"
    r"\bActivator\.CreateInstance\b|\bMarshal\.GetDelegateForFunctionPointer\b|\bVirtualAlloc\b"
)


def _msbuild(tree: FileTree, path: str) -> Iterator[Finding]:
    text = read_text(tree, path)
    if text is None:
        return
    commands = [
        (m.start(), m.group(1) if m.group(1) is not None else m.group(2))
        for m in _EXEC_COMMAND.finditer(text)
    ]
    commands += list(_bodies(text, _EVENT_OPEN, _EVENT_CLOSE))
    for start, command in sorted(commands):
        for line in html.unescape(command).splitlines():
            if _loader_shape(line):
                yield Finding(
                    Severity.CRITICAL,
                    "msbuild-command",
                    path,
                    "MSBuild runs this command when the project builds, and it decodes text "
                    "into a shell or downloads and runs something",
                    text.count("\n", 0, start) + 1,
                    make_snippet(line),
                )
                return
    for start, code in _bodies(text, _TASK_OPEN, _TASK_CLOSE):
        run = _TASK_RUN.search(code)
        if run is not None and _TASK_FETCH.search(code):
            pos = start + run.start()
            yield Finding(
                Severity.CRITICAL,
                "msbuild-inline-task",
                path,
                "this inline MSBuild task is C# that runs when the task does, and it downloads "
                "or decodes something and then runs or loads it",
                text.count("\n", 0, pos) + 1,
                make_snippet(_line_at(text, pos)),
            )
            return


def _line_at(text: str, pos: int) -> str:
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    return text[start : end if end != -1 else len(text)]
