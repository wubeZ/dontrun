"""Output for a GitHub Actions step: annotations, a job summary and step outputs.

Paths, messages and snippets come from the pull request, so they're
untrusted. Each annotation is one workflow command on one line: control
characters are escaped first, then `%`, CR and LF as GitHub's toolkit does,
and `:` and `,` too in properties. A crafted file name can't end the
command early or start a new one. In the job summary every untrusted
string sits in a code span, so it can't add a link, an image or HTML.
"""

import re
from collections import Counter

from dontrun.finding import Finding, Severity
from dontrun.report import safe

_LEVEL = {Severity.CRITICAL: "error", Severity.WARNING: "warning"}


def escape_data(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def escape_property(text: str) -> str:
    return escape_data(text).replace(":", "%3A").replace(",", "%2C")


def annotation(f: Finding) -> str:
    """The workflow command that shows `f` on its file in the pull request."""
    props = [f"file={escape_property(safe(f.path))}"]
    if f.line is not None:
        props.append(f"line={f.line}")
    props.append(f"title={escape_property(f'dontrun {f.severity.label}: {f.rule_id}')}")
    message = safe(f.message)
    if f.snippet:
        message += "\n> " + safe(f.snippet)
    return f"::{_LEVEL[f.severity]} {','.join(props)}::{escape_data(message)}"


def annotations(findings: list[Finding]) -> str:
    return "".join(annotation(f) + "\n" for f in findings)


def _code(text: str) -> str:
    """A Markdown code span that holds `text` as is, safe inside a table cell."""
    text = safe(text).replace("|", "\\|")
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * (longest + 1)
    return f"{fence} {text} {fence}"


def summary(findings: list[Finding], base: str) -> str:
    """The job summary, in Markdown."""
    counts = Counter(f.severity for f in findings)
    lines = ["## dontrun", ""]
    if not findings:
        lines.append(
            f"This pull request adds nothing that runs on its own, compared with `{base[:12]}`."
        )
        return "\n".join(lines) + "\n"
    critical, warnings = counts[Severity.CRITICAL], counts[Severity.WARNING]
    lines.append(
        f"This pull request adds {critical} critical "
        f"finding{'s' if critical != 1 else ''} and {warnings} "
        f"warning{'s' if warnings != 1 else ''} compared with `{base[:12]}`. Each one is "
        "code that can run on its own when someone opens, installs, tests or commits "
        "in the project. `dontrun explain RULE` says what a rule means."
    )
    lines += ["", "| Severity | Where | Rule | What runs |", "| --- | --- | --- | --- |"]
    for f in findings:
        where = f.path + (f":{f.line}" if f.line is not None else "")
        what = f.message + (f" > {f.snippet}" if f.snippet else "")
        lines.append(
            f"| {f.severity.label} | {_code(where)} | {_code(f.rule_id)} | {_code(what)} |"
        )
    return "\n".join(lines) + "\n"


def outputs(findings: list[Finding]) -> str:
    """Step outputs, in the format of the file GITHUB_OUTPUT names."""
    counts = Counter(f.severity for f in findings)
    return f"new-critical={counts[Severity.CRITICAL]}\nnew-warnings={counts[Severity.WARNING]}\n"
