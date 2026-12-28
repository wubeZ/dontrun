"""`dontrun diff BASE HEAD`: findings that HEAD adds compared with BASE.

Both commits are read from the repo's `.git` with dontrun's own object
reader, the same way branches are scanned, so nothing is checked out and
git never runs. The working tree isn't read, so a checkout's own `.git`
files, such as the hooks folder and config a CI runner writes, are never
reported as new.

Two findings match when their severity, rule, path, message and snippet are
the same. The line isn't compared, so an install script that only moved
down a few lines isn't new, but one whose command changed is. Matching
counts copies, so a second copy of a finding in one file is new.
"""

import re
from collections import Counter
from dataclasses import dataclass

from dulwich.objects import Commit

from dontrun.checks import scan
from dontrun.checks._git import git_dirs, work_tree
from dontrun.finding import Finding, Severity
from dontrun.gitobjects import (
    BudgetExceeded,
    GitReadError,
    ObjectReader,
    peel_to_commit,
    read_refs,
)
from dontrun.reftree import RefTree
from dontrun.tree import FileTree, Limits, NotScannable

_Key = tuple[Severity, str, str, str, str | None]
_SHA = re.compile(r"[0-9a-f]{40}")
# A revision is a name followed by any number of ^ or ^N parent steps.
_PARENTS = re.compile(r"\^([1-9]?)$")


@dataclass(frozen=True, slots=True)
class DiffResult:
    findings: list[Finding]
    base: str  # the commits compared, as hex SHA-1s
    head: str


def _key(f: Finding) -> _Key:
    return (f.severity, f.rule_id, f.path, f.message, f.snippet)


def new_findings(base: list[Finding], head: list[Finding]) -> list[Finding]:
    """The findings in `head` that `base` doesn't have, copies counted."""
    left = Counter(_key(f) for f in base)
    new: list[Finding] = []
    for f in head:
        key = _key(f)
        if left[key]:
            left[key] -= 1
        else:
            new.append(f)
    return new


def diff(tree: FileTree, base: str, head: str, limits: Limits) -> DiffResult:
    """Scan two commits of the repo in `tree` and keep what `head` adds.

    NotScannable when the tree has no single repo or a revision doesn't
    name a commit in it.
    """
    git_dir = _git_dir(tree)
    reader = ObjectReader(tree, git_dir, limits.max_file_size, limits.max_total_size)
    base_sha = resolve(tree, git_dir, reader, base)
    head_sha = resolve(tree, git_dir, reader, head)
    before = _scan_commit(reader, base_sha, git_dir, base, limits)
    after = _scan_commit(reader, head_sha, git_dir, head, limits)
    return DiffResult(new_findings(before, after), base_sha, head_sha)


def _git_dir(tree: FileTree) -> str:
    dirs = git_dirs(tree)
    if ".git" in dirs:
        return ".git"
    if len(dirs) == 1:
        return dirs[0]
    if not dirs:
        raise NotScannable(f"{tree.label} has no .git folder")
    raise NotScannable(f"{tree.label} holds more than one repo; pass the one to compare")


def resolve(tree: FileTree, git_dir: str, reader: ObjectReader, rev: str) -> str:
    """The commit a revision names: a SHA-1, HEAD or a ref name, then ^ or ^N steps."""
    steps: list[int] = []
    name = rev
    while match := _PARENTS.search(name):
        steps.insert(0, int(match.group(1) or 1))
        name = name[: match.start()]
    refs = read_refs(tree, git_dir)
    sha = _ref_sha(tree, git_dir, refs, name)
    if sha is None:
        raise NotScannable(f"{rev} isn't a commit or a ref in {git_dir}")
    try:
        commit = peel_to_commit(reader, sha)
        if commit is None:
            raise NotScannable(f"{rev} doesn't name a commit")
        for step in steps:
            obj = reader.parse(commit, Commit)
            assert isinstance(obj, Commit)
            if len(obj.parents) < step:
                raise NotScannable(f"{rev} names a parent the commit doesn't have")
            commit = obj.parents[step - 1].decode()
    except GitReadError as err:
        raise NotScannable(f"can't read {rev}: {err}") from None
    return commit


def _ref_sha(tree: FileTree, git_dir: str, refs: dict[str, str], name: str) -> str | None:
    if _SHA.fullmatch(name):
        return name
    if name == "HEAD":
        if "HEAD" in refs:  # detached
            return refs["HEAD"]
        data = tree.read(f"{git_dir}/HEAD") or b""
        head = data.decode("utf-8", "replace").strip()
        return refs.get(head[4:].strip()) if head.startswith("ref:") else None
    for full in (name, f"refs/heads/{name}", f"refs/tags/{name}", f"refs/remotes/{name}"):
        if full in refs:
            return refs[full]
    return None


def _scan_commit(
    reader: ObjectReader, commit: str, git_dir: str, label: str, limits: Limits
) -> list[Finding]:
    try:
        ref_tree = RefTree(reader, commit, work_tree(git_dir), label, limits)
    except BudgetExceeded:
        raise NotScannable(
            f"reading {label} reached the total size limit; raise --max-total-size"
        ) from None
    except GitReadError as err:
        raise NotScannable(f"can't read {label}: {err}") from None
    findings = scan(ref_tree)
    if ref_tree.truncated:
        raise NotScannable(f"reading {label} reached the total size limit; raise --max-total-size")
    return findings
