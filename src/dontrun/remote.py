"""Fetch a repository over HTTPS into memory, for `dontrun https://...`.

A booby-trapped repo is usually shared as a link. Cloning it to look inside
already runs nothing, but the next `git` command in it can: hooks, an
fsmonitor or a filter. So dontrun fetches every branch and tag with dulwich's
HTTP client into memory, indexes the pack with the same size limits as a
local `.git`, and scans it as a repo with no working tree. Nothing is checked
out or written to disk.

Only smart HTTPS is used. The client sends no credentials, reads no git
config and runs no credential helper or other program. A redirect to a URL
that isn't HTTPS is refused, so a pack can't arrive over plain HTTP.
"""

import time
from collections.abc import Mapping
from typing import Any, cast
from urllib.parse import urlsplit, urlunsplit

import urllib3
from dulwich.client import (
    HTTPProxyUnauthorized,
    HTTPUnauthorized,
    Urllib3HttpGitClient,
    default_urllib3_manager,
)
from dulwich.errors import GitProtocolError, HangupException, NotGitRepository
from dulwich.objects import ObjectID
from dulwich.refs import Ref

from dontrun.finding import Severity
from dontrun.gitobjects import BudgetExceeded, GitReadError, index_pack
from dontrun.scanner import MAX_REFS
from dontrun.tree import BaseTree, Entry, EntryKind, Limits, NotScannable

# Schemes a fetch may use, redirects included. Tests add "http" to serve a
# repo from 127.0.0.1.
SCHEMES: frozenset[str] = frozenset({"https"})
TIMEOUT = 30.0  # seconds without data before a request fails
DEADLINE = 600.0  # seconds for the whole fetch

_REF_PREFIXES = (b"refs/heads/", b"refs/tags/")
_URL_PREFIXES = ("https://", "http://", "git://", "ssh://", "git+ssh://", "file://")

# Words that follow owner/repo in a link to a page of the repo on GitHub,
# Bitbucket, Gitea, Forgejo and Codeberg, such as /owner/repo/tree/main or
# /owner/repo/src/branch/main. GitLab puts /-/ before them instead, since its
# groups can nest.
_PAGE_WORDS = frozenset(
    {"tree", "blob", "src", "commit", "commits", "releases", "tags", "branches", "pulls",
     "pull", "issues", "raw", "actions", "wiki"}
)  # fmt: skip


def repo_path(path: str) -> str:
    """The repo's own path from a link to one of its pages."""
    if "/-/" in path:
        return path.split("/-/", 1)[0]
    parts = path.split("/")
    # parts[0] is "" for a path starting with /, then owner and repo.
    if len(parts) > 3 and parts[3] in _PAGE_WORDS:
        return "/".join(parts[:3])
    return path


def is_url(target: str) -> bool:
    """True when the target looks like a repository URL rather than a path."""
    lower = target.lower()
    return lower.startswith(_URL_PREFIXES) or (
        lower.startswith("git@") and ":" in target.split("/", 1)[0]
    )


class MemTree(BaseTree):
    """Files held in memory: the `.git` folder of a fetched repo."""

    def __init__(self, label: str, limits: Limits, files: Mapping[str, bytes]) -> None:
        super().__init__(label, limits)
        self._files = dict(files)
        for path, data in self._files.items():
            self._entries[path] = Entry(path, EntryKind.FILE, len(data))

    def read(self, path: str) -> bytes | None:
        return self._files.get(path)

    def warn(self, rule_id: str, path: str, message: str) -> None:
        self._issue(Severity.WARNING, rule_id, path, message)


class _TooBig(Exception):
    pass


class _TooSlow(Exception):
    pass


def _check_scheme(url: str) -> None:
    if urlsplit(url).scheme.lower() not in SCHEMES:
        raise NotScannable(f"refusing to follow a redirect to {url}")


class _HttpsPool(urllib3.PoolManager):
    """A urllib3 pool that refuses any URL that isn't HTTPS, redirects included."""

    def urlopen(
        self, method: str, url: str, redirect: bool = True, **kw: Any
    ) -> urllib3.BaseHTTPResponse:
        _check_scheme(url)
        return super().urlopen(method, url, redirect=redirect, **kw)


class _HttpsProxy(urllib3.ProxyManager):
    """The same check when the environment sets an https_proxy."""

    def urlopen(
        self, method: str, url: str, redirect: bool = True, **kw: Any
    ) -> urllib3.BaseHTTPResponse:
        _check_scheme(url)
        return super().urlopen(method, url, redirect=redirect, **kw)


class _NoHaves:
    """A graph walker for a fetch into an empty repo: nothing to offer."""

    def __next__(self) -> ObjectID | None:
        return None

    def ack(self, sha: ObjectID, /) -> None:
        pass

    def nak(self) -> None:
        pass


def fetch(url: str, limits: Limits, all_refs: bool = True) -> MemTree:
    """Fetch branches and tags into memory. NotScannable when that isn't possible."""
    parts = urlsplit(url)
    if parts.scheme.lower() not in SCHEMES:
        raise NotScannable(f"can't fetch {url}: dontrun fetches only https:// URLs")
    if parts.username or parts.password:
        raise NotScannable("remove the user name and password from the URL")
    if not parts.hostname:
        raise NotScannable(f"can't fetch {url}: the URL has no host")
    clean = urlunsplit((parts.scheme, parts.netloc, repo_path(parts.path), "", ""))

    manager = default_urllib3_manager(
        None,
        pool_manager_cls=_HttpsPool,
        proxy_manager_cls=_HttpsProxy,
        base_url=clean,
        timeout=TIMEOUT,
    )
    # thin_packs stays on, because some servers refuse a client without it. A
    # thin pack can only delta against objects the client says it has, and this
    # client has none. index_pack refuses a delta whose base isn't in the pack.
    client = Urllib3HttpGitClient(clean, dumb=False, pool_manager=manager, config=None, quiet=True)

    chosen: list[tuple[str, str]] = []
    total_refs = 0

    def determine_wants(refs: Mapping[Ref, ObjectID], depth: int | None = None) -> list[ObjectID]:
        nonlocal total_refs
        if client.dumb:
            raise NotScannable(f"{url} isn't served with git's smart HTTP protocol")
        head = refs.get(Ref(b"HEAD"))
        # Refs at HEAD's commit go first, branches before tags, so the ref
        # limit never drops the default branch.
        listed = sorted(
            (
                (name, sha)
                for name, sha in refs.items()
                if name.startswith(_REF_PREFIXES) and not name.endswith(b"^{}")
            ),
            key=lambda ref: (ref[1] != head, not ref[0].startswith(b"refs/heads/"), ref[0]),
        )
        if not all_refs:
            listed = listed[:1]
        total_refs = len(listed)
        for name, sha in listed[:MAX_REFS]:
            chosen.append((name.decode("utf-8", "replace"), sha.decode("ascii", "replace")))
        return list(dict.fromkeys(ObjectID(sha.encode()) for _, sha in chosen))

    pack = bytearray()
    deadline = time.monotonic() + DEADLINE

    def pack_data(chunk: bytes) -> int:
        pack.extend(chunk)
        if len(pack) > limits.max_total_size:
            raise _TooBig
        if time.monotonic() > deadline:
            raise _TooSlow
        return len(chunk)

    try:
        result = client.fetch_pack(repo_path(parts.path), determine_wants, _NoHaves(), pack_data)
    except NotScannable:
        raise
    except _TooBig:
        raise NotScannable(
            f"{url} sends more than {limits.max_total_size >> 20} MB; raise --max-total-size "
            "to scan it"
        ) from None
    except _TooSlow:
        raise NotScannable(f"fetching {url} took more than {DEADLINE:.0f} seconds") from None
    except (HTTPUnauthorized, HTTPProxyUnauthorized):
        raise NotScannable(
            f"{url} doesn't exist or asks for a login; dontrun fetches only public repos. "
            "For a private one, download a zip of the repo and scan that"
        ) from None
    except (NotGitRepository, GitProtocolError, HangupException) as err:
        reason = str(err) or "the server didn't answer like a git repo"
        raise NotScannable(f"can't fetch {clean}: {reason}") from None
    except (urllib3.exceptions.HTTPError, OSError) as err:
        raise NotScannable(f"can't reach {url}: {err}") from None

    files: dict[str, bytes] = {}
    if pack:
        try:
            idx = index_pack(bytes(pack), limits.max_file_size, limits.max_total_size)
        except BudgetExceeded:
            raise NotScannable(
                f"{url} unpacks past {limits.max_total_size >> 20} MB; raise "
                "--max-total-size to scan it"
            ) from None
        except GitReadError as err:
            raise NotScannable(f"{url} sent a pack dontrun can't read: {err}") from None
        name = bytes(pack[-20:]).hex()
        files[f".git/objects/pack/pack-{name}.pack"] = bytes(pack)
        files[f".git/objects/pack/pack-{name}.idx"] = idx

    symrefs = cast(dict[bytes, bytes], result.symrefs or {})
    head_ref = symrefs.get(b"HEAD")
    head = head_ref.decode("utf-8", "replace") if head_ref is not None else "refs/heads/main"
    refs = cast(dict[bytes, bytes], result.refs or {})
    head_sha = refs.get(b"HEAD")
    if (
        head_ref is not None
        and not all_refs
        and chosen
        and head_sha is not None
        and chosen[0][1] == head_sha.decode("ascii", "replace")
    ):
        chosen = [(head, chosen[0][1])]
    files[".git/packed-refs"] = "".join(f"{sha} {name}\n" for name, sha in chosen).encode()
    files[".git/HEAD"] = f"ref: {head}\n".encode()

    tree = MemTree(clean, limits, files)
    if total_refs > MAX_REFS:
        tree.warn(
            "git-too-many-refs",
            ".git",
            f"repo has {total_refs} branches and tags; only the first {MAX_REFS} were fetched "
            "and scanned",
        )
    return tree
