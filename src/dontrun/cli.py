"""Command line: `dontrun <folder or .zip>`.

Exit codes: 0 clean, 1 warnings, 2 critical, 3 dontrun couldn't scan. Usage
errors also exit 3, not argparse's usual 2, so they never look like a
critical finding.
"""

import argparse
import contextlib
import fnmatch
import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import NoReturn

from dontrun import __version__, agent, remote
from dontrun import demo as demo_module
from dontrun import harden as harden_module
from dontrun.report import exit_code, safe, to_json, to_text
from dontrun.rules import RULES, Severity, rule_text
from dontrun.sarif import to_sarif
from dontrun.scanner import ScanResult, scan_all
from dontrun.tree import MIB, Limits, NotScannable, ZipTree, open_tree

EXIT_ERROR = 3


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(EXIT_ERROR, f"{self.prog}: error: {message}\n")


def _build_parser() -> argparse.ArgumentParser:
    defaults = Limits()
    parser = _Parser(
        prog="dontrun",
        description=(
            "Report every place in a folder or zip where code could run on its own "
            "when you open, install, test or commit it. Reads files only; runs nothing."
        ),
        epilog=(
            "Exit codes: 0 clean, 1 warnings, 2 critical, 3 couldn't scan. "
            "Run 'dontrun explain' to list the rules, or 'dontrun explain RULE' for one. "
            "Run 'dontrun demo' to scan a harmless copy of a booby-trapped repo, "
            "or 'dontrun harden' to check your own git, editor and npm settings."
        ),
    )
    parser.add_argument(
        "target",
        help="folder or .zip to scan, or an https:// repo URL to fetch into memory and scan",
    )
    _add_format(parser)
    parser.add_argument(
        "--no-branches",
        action="store_true",
        help="scan only the files as given, not every branch and tag in .git; for a URL, "
        "fetch and scan only the default branch",
    )
    parser.add_argument(
        "--min-severity",
        choices=["warning", "critical"],
        default="warning",
        help="hide findings below this severity; the exit code follows what's shown",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="hide findings in paths matching GLOB, such as 'tests/*' (repeatable)",
    )
    parser.add_argument("--version", action="version", version=f"dontrun {__version__}")
    zips = parser.add_argument_group("limits")
    zips.add_argument(
        "--max-file-size",
        type=int,
        metavar="MB",
        default=defaults.max_file_size // MIB,
        help="skip files bigger than this (default: %(default)s)",
    )
    zips.add_argument(
        "--max-total-size",
        type=int,
        metavar="MB",
        default=defaults.max_total_size // MIB,
        help="stop reading a zip or a fetched repo past this unpacked size (default: %(default)s)",
    )
    zips.add_argument(
        "--max-entries",
        type=int,
        metavar="N",
        default=defaults.max_entries,
        help="read at most this many zip entries (default: %(default)s)",
    )
    zips.add_argument(
        "--max-ratio",
        type=float,
        metavar="R",
        default=defaults.max_ratio,
        help="skip zip entries that unpack more than R times their size (default: %(default)s)",
    )
    return parser


def explain(argv: list[str]) -> int:
    if not argv:
        width = max(len(r) for r in RULES)
        for rule in RULES.values():
            print(f"{rule.id:<{width}}  {rule.title}")
        return 0
    rule = RULES.get(argv[0])
    if rule is None:
        print(
            f"dontrun: no rule named {safe(argv[0])!r}; run 'dontrun explain' for the list",
            file=sys.stderr,
        )
        return EXIT_ERROR
    print(rule_text(rule))
    return 0


def demo(argv: list[str]) -> int:
    """Scan a harmless copy of the Upwork sample, built in memory."""
    parser = _Parser(prog="dontrun demo", description=demo_module.__doc__)
    _add_format(parser)
    args = parser.parse_args(argv)
    limits = Limits()
    with ZipTree(demo_module.build_zip(), limits, label=demo_module.LABEL) as tree:
        result = scan_all(tree, limits)
    return _report(demo_module.LABEL, result, args.format)


def harden(argv: list[str]) -> int:
    """Check your own git, editor, package manager and AI agent settings.

    Changes nothing unless you pass --apply.
    """
    parser = _Parser(prog="dontrun harden", description=harden.__doc__)
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", help="print JSON instead of text")
    output.add_argument(
        "--apply",
        action="store_true",
        help="make the missing changes in your config files, asking before each one",
    )
    parser.add_argument(
        "--yes", action="store_true", help="with --apply, make every change without asking"
    )
    args = parser.parse_args(argv)
    if args.yes and not args.apply:
        parser.error("--yes only works with --apply")
    env = harden_module.Env.current()
    areas = harden_module.run(env)
    if args.json:
        print(harden_module.to_json(areas))
        return harden_module.exit_code(areas)
    color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
    if not args.apply:
        print(harden_module.to_text(areas, color=color))
        return harden_module.exit_code(areas)
    if not args.yes and not sys.stdin.isatty():
        parser.error("--apply asks before each change; pass --yes to make them all without asking")
    return _apply(env, areas, ask=None if args.yes else _ask)


def _ask(question: str) -> bool:
    try:
        return input(f"{question} [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:
        return False


def _apply(
    env: harden_module.Env,
    areas: list[tuple[str, list[harden_module.Check] | None]],
    ask: Callable[[str], bool] | None,
) -> int:
    """Offer each fix --apply can make, then show the settings again."""
    stamp = harden_module.stamp_now()
    by_hand: list[harden_module.Check] = []
    touched: set[Path] = set()
    for check in (c for _, checks in areas for c in checks or [] if harden_module.needs_fix(c)):
        if not check.edits:
            by_hand.append(check)
            continue
        print(f"{check.area}: {check.setting}")
        print(f"  breaks: {check.breaks}")
        files = ", ".join(safe(str(edit.path)) for edit in check.edits)
        if ask is not None and not ask(f"  Change {files}?"):
            print("  skipped")
            continue
        for edit in check.edits:
            try:
                applied = harden_module.apply_edit(edit, stamp, touched)
            except (harden_module.CantEditError, OSError) as err:
                print(f"  didn't change {safe(str(edit.path))}: {safe(str(err))}")
                by_hand.append(check)
                break
            backup = f" (backup: {safe(str(applied.backup))})" if applied.backup else ""
            print(f"  changed {safe(str(applied.path))}{backup}")
            if edit.note:
                print(f"  next: {edit.note}")
    if by_hand:
        print("\nChange these by hand:")
        for check in by_hand:
            print(f"  {check.area}: {check.setting}")
            print(f"    fix: {safe(check.fix)}")
    after = harden_module.run(env)
    changed = len(touched)
    print(f"\nChanged {changed} file{'s' if changed != 1 else ''}. {harden_module.summary(after)}")
    return harden_module.exit_code(after)


def guard(argv: list[str]) -> int:
    """Scan the current folder, then start an AI coding agent in it."""
    parser = _Parser(
        prog="dontrun guard",
        description="Scan the current folder, then start the command after it, such as "
        "an AI coding agent. On critical findings the command doesn't start.",
        epilog="Example: dontrun guard -- claude. Exit codes: 2 when critical findings "
        "stopped the command, 3 when dontrun couldn't scan or start it, otherwise the "
        "command's own exit code.",
    )
    parser.add_argument(
        "--anyway", action="store_true", help="start the command even with critical findings"
    )
    parser.add_argument(
        "--no-branches", action="store_true", help="scan only the files, not every branch and tag"
    )
    parser.add_argument("command", nargs=argparse.REMAINDER, help="the command to start")
    args = parser.parse_args(argv)
    command: list[str] = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("give the command to start, such as: dontrun guard -- claude")
    folder = Path.cwd()
    program = agent.find_program(command[0], folder, os.environ)
    if program is None:
        print(
            f"dontrun: can't find {safe(command[0])} outside this folder; dontrun never "
            "starts a program from the folder it scanned",
            file=sys.stderr,
        )
        return EXIT_ERROR
    limits = Limits()
    try:
        result = agent.scan_folder(folder, limits, branches=not args.no_branches)
    except NotScannable as err:
        print(f"dontrun: {safe(str(err))}", file=sys.stderr)
        return EXIT_ERROR
    found = agent.verdict(result)
    if result.findings:
        color = sys.stderr.isatty() and "NO_COLOR" not in os.environ
        text = to_text(".", result.findings, color=color, refs_scanned=result.refs_scanned)
        print(text, file=sys.stderr)
    if found.critical and not args.anyway:
        print(
            f"dontrun: didn't start {safe(command[0])}. Read the findings above, or run "
            "'dontrun guard --anyway -- ...' to start it here anyway.",
            file=sys.stderr,
        )
        return 2
    if not result.findings:
        print("dontrun: nothing found that runs on its own", file=sys.stderr)
    sys.stderr.flush()
    sys.stdout.flush()
    return agent.launch(program, [command[0], *command[1:]])


def hook(argv: list[str]) -> int:
    """A UserPromptSubmit hook for Claude Code and Codex."""
    parser = _Parser(
        prog="dontrun hook",
        description="A UserPromptSubmit hook for Claude Code and Codex. Before the first "
        "prompt of a session in a folder, it scans the folder and blocks the prompt on "
        "critical findings.",
        epilog="Set it up with 'dontrun hook --print-config' and add the output to "
        "~/.claude/settings.json or ~/.codex/hooks.json.",
    )
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument(
        "--print-config", action="store_true", help="print the hooks block to add to your settings"
    )
    actions.add_argument(
        "--allow",
        metavar="FOLDER",
        help="stop blocking prompts in FOLDER, after you've read its findings",
    )
    args = parser.parse_args(argv)
    if args.print_config:
        print(agent.hook_config())
        return 0
    home = Path.home()
    cache = agent.HookCache.load(agent.cache_file(os.environ, home))
    if args.allow:
        folder = str(Path(args.allow).resolve())
        if folder not in cache.allowed:
            cache.allowed.append(folder)
        cache.save()
        print(f"dontrun: prompts in {safe(folder)} are no longer blocked")
        return 0
    raw = sys.stdin.read(agent.MAX_HOOK_INPUT)
    reply = agent.hook(raw, cache, home, Limits())
    # A read-only home only means the next prompt scans again.
    with contextlib.suppress(OSError):
        cache.save()
    sys.stdout.write(reply.stdout)
    sys.stderr.write(reply.stderr)
    return reply.code


def _add_format(parser: argparse.ArgumentParser) -> None:
    formats = parser.add_mutually_exclusive_group()
    formats.add_argument(
        "--json",
        action="store_const",
        const="json",
        dest="format",
        help="print JSON instead of text",
    )
    formats.add_argument(
        "--sarif",
        action="store_const",
        const="sarif",
        dest="format",
        help="print SARIF 2.1.0, for GitHub code scanning",
    )
    parser.set_defaults(format="text")


def _report(label: str, result: ScanResult, output: str) -> int:
    if output == "json":
        print(to_json(label, result.findings, result.refs_scanned))
    elif output == "sarif":
        print(to_sarif(result.findings, result.refs_scanned))
    else:
        color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
        print(to_text(label, result.findings, color=color, refs_scanned=result.refs_scanned))
    return exit_code(result.findings)


def run(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    # `explain`, `demo`, `harden`, `guard` and `hook` are words, not flags, so a
    # folder with one of those names needs a path such as ./explain.
    if argv[:1] == ["explain"]:
        return explain(argv[1:])
    if argv[:1] == ["demo"]:
        return demo(argv[1:])
    if argv[:1] == ["harden"]:
        return harden(argv[1:])
    if argv[:1] == ["guard"]:
        return guard(argv[1:])
    if argv[:1] == ["hook"]:
        return hook(argv[1:])
    args = _build_parser().parse_args(argv)
    limits = Limits(
        max_file_size=args.max_file_size * MIB,
        max_total_size=args.max_total_size * MIB,
        max_entries=args.max_entries,
        max_ratio=args.max_ratio,
    )
    target: str = args.target
    url = remote.is_url(target)
    try:
        tree = (
            remote.fetch(target, limits, all_refs=not args.no_branches)
            if url
            else open_tree(Path(target), limits)
        )
    except NotScannable as err:
        print(f"dontrun: {safe(str(err))}", file=sys.stderr)
        return EXIT_ERROR
    with tree:
        # A fetched repo has no working tree, only refs, so its refs are always
        # scanned, and its default branch stands in for the working tree.
        result = scan_all(tree, limits, branches=url or not args.no_branches, checkout_head=url)
    floor = Severity.CRITICAL if args.min_severity == "critical" else Severity.WARNING
    patterns: list[str] = args.exclude
    result.findings = [
        f
        for f in result.findings
        if f.severity >= floor and not any(fnmatch.fnmatchcase(f.path, p) for p in patterns)
    ]
    return _report(tree.label if url else target, result, args.format)


def main() -> NoReturn:
    sys.exit(run())
