"""Scan the files as given, then every branch and tag of each repo inside them."""

from collections.abc import Callable
from dataclasses import dataclass, field, replace

from dulwich.objects import Commit

from dontrun.checks import scan
from dontrun.checks._git import git_dirs, work_tree
from dontrun.finding import Finding, Severity
from dontrun.gitobjects import (
    BudgetExceeded,
    GitReadError,
    ObjectReader,
    Ref,
    head_ref,
    peel_to_commit,
    read_refs,
)
from dontrun.reftree import RefTree
from dontrun.tree import FileTree, Limits

MAX_REFS = 200
# Commits read from the default branch's history to find out which tags are
# old. A tag further back than this counts like a branch.
MAX_HISTORY = 100_000

_Key = tuple[Severity, str, str, int | None, str, str | None]
_RefKey = tuple[Severity, str, str, str]


@dataclass
class ScanResult:
    findings: list[Finding]
    refs_scanned: list[str] = field(default_factory=lambda: list[str]())


@dataclass
class _Repo:
    reader: ObjectReader
    # The commit HEAD names, or None when HEAD is missing or unreadable.
    head: str | None = None
    # The commit of each tag scanned, by its label.
    tags: dict[str, str] = field(default_factory=lambda: dict[str, str]())


def _key(f: Finding) -> _Key:
    return (f.severity, f.rule_id, f.path, f.line, f.message, f.snippet)


def scan_all(
    tree: FileTree,
    limits: Limits,
    branches: bool = True,
    on_ref: Callable[[int, int], None] | None = None,
    checkout_head: bool = False,
) -> ScanResult:
    """Scan the tree, then each branch and tag in it.

    on_ref is called before each branch or tag with its number, from 1, and
    how many the repo has, so a caller can show progress.

    checkout_head is for a tree that holds only `.git`, such as a fetched
    repo. A clone checks out the default branch, so its findings are
    reported as the files as given, without naming the branch.
    """
    findings = scan(tree)
    if not branches:
        return ScanResult(findings)

    # A finding already in the working tree isn't repeated for each branch
    # that has it too. What's left is what a checkout would bring in.
    seen = {_key(f) for f in findings}
    # Branch-only findings are merged when they differ only in line or
    # snippet: old tags of one file otherwise repeat the same warning dozens
    # of times. The line and snippet shown are from the first ref.
    on_refs: dict[_RefKey, tuple[Finding, list[str]]] = {}
    scanned: list[str] = []
    repo_of_tag: dict[str, _Repo] = {}

    repos = git_dirs(tree)
    for git_dir in repos:
        repo = _Repo(ObjectReader(tree, git_dir, limits.max_file_size, limits.max_total_size))
        head = head_ref(tree, git_dir)
        # The default branch goes first, so the ref limit never drops it.
        refs = sorted(read_refs(tree, git_dir).items(), key=lambda ref: (ref[0] != head, ref[0]))
        if len(refs) > MAX_REFS:
            findings.append(
                Finding(
                    Severity.WARNING,
                    "git-too-many-refs",
                    git_dir,
                    f"repo has {len(refs)} branches and tags; only the first {MAX_REFS} "
                    "were scanned",
                )
            )
            refs = refs[:MAX_REFS]
        # Findings per commit tree, since many refs often share one.
        by_tree: dict[str, list[Finding]] = {}
        nested = work_tree(git_dir)
        for number, (name, sha) in enumerate(refs, 1):
            if on_ref is not None:
                on_ref(number, len(refs))
            label = Ref(name, sha).short
            if len(repos) > 1:
                label = f"{nested.rstrip('/') or '.'}: {label}"
            try:
                commit = peel_to_commit(repo.reader, sha)
                if commit is None:
                    continue
                ref_tree = RefTree(repo.reader, commit, nested, label, limits)
            except BudgetExceeded:
                findings.append(_budget_finding(git_dir, label))
                break
            except GitReadError as err:
                findings.append(
                    Finding(
                        Severity.WARNING,
                        "git-ref-unreadable",
                        git_dir,
                        f"couldn't read {label}: {err}",
                    )
                )
                continue
            scanned.append(label)
            if name == head:
                repo.head = commit
            elif name.startswith("refs/tags/"):
                repo.tags[label] = commit
                repo_of_tag[label] = repo
            if ref_tree.tree_id not in by_tree:
                by_tree[ref_tree.tree_id] = scan(ref_tree)
            if ref_tree.truncated:
                findings.append(_budget_finding(git_dir, label))
            for f in by_tree[ref_tree.tree_id]:
                if _key(f) in seen:
                    continue
                if checkout_head and name == head:
                    seen.add(_key(f))
                    findings.append(f)
                    continue
                labels = on_refs.setdefault((f.severity, f.rule_id, f.path, f.message), (f, []))[1]
                if label not in labels:
                    labels.append(label)
            if ref_tree.truncated:
                break

    old = _old_tags([labels for _, labels in on_refs.values()], repo_of_tag)
    findings += [
        replace(f, refs=tuple(labels), old_tags=all(label in old for label in labels))
        for f, labels in on_refs.values()
    ]
    return ScanResult(sorted(findings, key=Finding.sort_key), scanned)


def _old_tags(ref_lists: list[list[str]], repo_of_tag: dict[str, _Repo]) -> set[str]:
    """The tags that point into their repo's default branch history.

    Only tags of findings that are on no branch are looked up, since a
    finding that's on a branch counts whatever its tags are. A tag the walk
    doesn't reach, because history is missing or too long, isn't old.
    """
    wanted: dict[int, tuple[_Repo, set[str]]] = {}
    for labels in ref_lists:
        if all(label in repo_of_tag for label in labels):
            for label in labels:
                repo = repo_of_tag[label]
                wanted.setdefault(id(repo), (repo, set()))[1].add(label)
    old: set[str] = set()
    for repo, labels in wanted.values():
        if repo.head is None:
            continue
        reached = _in_history(repo.reader, repo.head, {repo.tags[label] for label in labels})
        old.update(label for label in labels if repo.tags[label] in reached)
    return old


def _in_history(reader: ObjectReader, head: str, targets: set[str]) -> set[str]:
    """The commits in `targets` that are `head` or one of its ancestors."""
    found: set[str] = set()
    queued = {head}
    stack = [head]
    while stack and found != targets and len(queued) <= MAX_HISTORY:
        sha = stack.pop()
        if sha in targets:
            found.add(sha)
        try:
            commit = reader.parse(sha, Commit)
        except BudgetExceeded:
            break
        except GitReadError:
            continue  # a missing parent, as in a shallow clone
        assert isinstance(commit, Commit)
        for parent in commit.parents:
            parent_sha = parent.decode()
            if parent_sha not in queued:
                queued.add(parent_sha)
                stack.append(parent_sha)
    return found


def _budget_finding(git_dir: str, label: str) -> Finding:
    return Finding(
        Severity.WARNING,
        "git-budget-exhausted",
        git_dir,
        f"stopped at {label}: unpacking git objects reached the total size limit, so it and "
        "the branches after it were scanned in part or not at all",
    )
