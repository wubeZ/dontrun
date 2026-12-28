"""The finding model shared by every check and report."""

from dataclasses import dataclass

from dontrun.rules import RULES, Severity

__all__ = ["Finding", "Severity", "make_snippet"]


@dataclass(frozen=True, slots=True)
class Finding:
    """One place where code could run on its own, or where dontrun couldn't look.

    `path` is relative to the scanned folder or zip, with `/` separators.
    `line` is 1-based, or None when the finding is about the whole file.
    `refs` is empty for findings in the files as given, and names the branches
    and tags otherwise. `old_tags` is set when every ref is a tag that points
    into the default branch's history: a checkout of a branch doesn't bring
    the finding in, so it doesn't count toward the verdict.
    """

    severity: Severity
    rule_id: str
    path: str
    message: str
    line: int | None = None
    snippet: str | None = None
    # Branches and tags the finding is on, when it's not in the working tree.
    refs: tuple[str, ...] = ()
    old_tags: bool = False

    def __post_init__(self) -> None:
        rule = RULES.get(self.rule_id)
        if rule is None or self.severity not in rule.severities:
            raise ValueError(f"unregistered rule or severity: {self.rule_id} {self.severity}")

    @property
    def counted(self) -> Severity:
        """The severity this finding adds to the verdict.

        A finding only on old tags is listed with its own severity but counts
        as a warning at most.
        """
        return min(self.severity, Severity.WARNING) if self.old_tags else self.severity

    def sort_key(self) -> tuple[bool, int, bool, str, int, str]:
        return (
            self.old_tags,
            -self.severity,
            bool(self.refs),
            self.path,
            self.line or 0,
            self.rule_id,
        )


SNIPPET_MAX = 160


def make_snippet(text: str) -> str:
    """Trim a line of scanned text for display."""
    text = text.strip()
    if len(text) > SNIPPET_MAX:
        return text[: SNIPPET_MAX - 3] + "..."
    return text
