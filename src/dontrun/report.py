"""Text and JSON output.

Paths and snippets come from the scanned files, so text output escapes control
and bidi characters. Otherwise a hostile file could hide a line or rewrite the
terminal with escape codes.
"""

import json
from collections import Counter

from dontrun import __version__
from dontrun.finding import Finding, Severity


def safe(text: str) -> str:
    """Escape every non-printable character, keeping plain spaces."""
    return "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in text)


# Bump when a field changes meaning or goes away. docs/schema.json describes it.
SCHEMA_VERSION = 1


def exit_code(findings: list[Finding]) -> int:
    """0 clean, 1 warnings, 2 critical. A finding only on old tags adds 1 at most."""
    return max((int(f.counted) for f in findings), default=0)


def verdict(findings: list[Finding]) -> str:
    """The verdict for exit_code, as a word: "critical", "warning" or "clean"."""
    return {2: "critical", 1: "warning", 0: "clean"}[exit_code(findings)]


def to_json(target: str, findings: list[Finding], refs_scanned: list[str] | None = None) -> str:
    counts = Counter(f.severity.label for f in findings)
    doc = {
        "schema_version": SCHEMA_VERSION,
        "tool": "dontrun",
        "version": __version__,
        "target": target,
        "verdict": verdict(findings),
        "summary": {s.label: counts.get(s.label, 0) for s in Severity},
        "refs_scanned": refs_scanned or [],
        "findings": [
            {
                "severity": f.severity.label,
                "rule_id": f.rule_id,
                "path": f.path,
                "line": f.line,
                "message": f.message,
                "snippet": f.snippet,
                "refs": list(f.refs),
                "old_tags": f.old_tags,
            }
            for f in findings
        ],
    }
    return json.dumps(doc, indent=2)


_COLORS = {Severity.CRITICAL: "\033[1;31m", Severity.WARNING: "\033[33m"}
_RESET = "\033[0m"
_MAX_REFS_SHOWN = 5
_DIM = "\033[2m"


def to_text(
    target: str,
    findings: list[Finding],
    color: bool = False,
    refs_scanned: list[str] | None = None,
) -> str:
    def paint(code: str, text: str) -> str:
        return f"{code}{text}{_RESET}" if color else text

    def show(f: Finding) -> None:
        location = safe(f.path) + (f":{f.line}" if f.line is not None else "")
        label = paint(_COLORS[f.severity], f"{f.severity.name:<8}")
        out.append(f"{label}  {location}  [{f.rule_id}]")
        out.append(f"          {safe(f.message)}")
        if f.snippet:
            out.append(paint(_DIM, f"          > {safe(f.snippet)}"))
        if f.refs:
            shown = ", ".join(f.refs[:_MAX_REFS_SHOWN])
            if len(f.refs) > _MAX_REFS_SHOWN:
                shown += f" and {len(f.refs) - _MAX_REFS_SHOWN} more"
            out.append(f"          only on {safe(shown)}; checking it out brings this in")
        out.append("")

    out: list[str] = []
    counted = [f for f in findings if not f.old_tags]
    old = [f for f in findings if f.old_tags]
    for f in counted:
        show(f)
    if old:
        out.append(
            "Only on old tags, which are earlier commits of the default branch. Checking out "
            "a branch doesn't bring these in, so they don't count toward the verdict."
        )
        out.append("")
        for f in old:
            show(f)

    counts = Counter(f.severity for f in counted)
    if refs_scanned and len(refs_scanned) > 1:
        out.append(f"Also scanned {len(refs_scanned)} branches and tags without checking them out.")
    if not findings:
        out.append(f"{safe(target)}: nothing found that runs on its own.")
        return "\n".join(out)
    if counts[Severity.CRITICAL]:
        line = (
            f"{safe(target)}: {counts[Severity.CRITICAL]} critical, "
            f"{_warnings(counts[Severity.WARNING])}. Don't open, install, test or "
            "commit in this project until you've read each finding."
        )
    elif counted:
        line = f"{safe(target)}: {_warnings(counts[Severity.WARNING])}, no critical findings."
    else:
        line = f"{safe(target)}: nothing found that runs on its own outside old tags."
    if old:
        line += " " + _old_tags_sentence(old, more=bool(counted))
    out.append(line)
    return "\n".join(out)


def _old_tags_sentence(old: list[Finding], more: bool) -> str:
    critical = sum(1 for f in old if f.severity is Severity.CRITICAL)
    n = f"{len(old)} more" if more else str(len(old))
    if len(old) == 1:
        return f"{n} finding is only on old tags{', and it is critical' if critical else ''}."
    of_them = f", {critical} of them critical" if critical else ""
    return f"{n} findings are only on old tags{of_them}."


def _warnings(n: int) -> str:
    return f"{n} warning" if n == 1 else f"{n} warnings"
