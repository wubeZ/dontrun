"""index_pack: a pack index built with the same size limits as ObjectReader."""

import io
from collections.abc import Callable

import pytest
from dulwich.object_format import SHA1
from dulwich.objects import Blob
from dulwich.pack import load_pack_index_file, write_pack_objects

from dontrun.gitobjects import GitReadError, index_pack


def delta_pack() -> tuple[bytes, dict[bytes, tuple[int, int]]]:
    """A pack of near-identical blobs, which dulwich stores mostly as deltas."""
    base = b"".join(b"line %d of a file that changes a little\n" % i for i in range(3000))
    blobs = [Blob.from_string(base + b"change %d\n" % n) for n in range(5)]
    out = io.BytesIO()
    entries, _ = write_pack_objects(out, [(b, None) for b in blobs], SHA1, deltify=True)
    return out.getvalue(), entries


def test_index_pack_matches_dulwich() -> None:
    data, expected = delta_pack()

    idx = index_pack(data, 50 << 20, 500 << 20)

    index = load_pack_index_file("x.idx", io.BytesIO(idx), SHA1)
    assert {sha: (offset, crc) for sha, offset, crc in index.iterentries()} == expected
    assert len(data) < 10_000  # mostly deltas, so this exercises delta resolution


def test_index_pack_stops_at_the_total_limit() -> None:
    data, _ = delta_pack()

    with pytest.raises(GitReadError):
        index_pack(data, 50 << 20, 300 << 10)


def _drop_a_byte(d: bytes) -> bytes:
    return d[:-21] + d[-20:]


def _flip_a_byte(d: bytes) -> bytes:
    return d[:40] + bytes([d[40] ^ 0xFF]) + d[41:]


def _bad_magic(d: bytes) -> bytes:
    return b"JUNK" + d[4:]


@pytest.mark.parametrize("damage", [_drop_a_byte, _flip_a_byte, _bad_magic])
def test_index_pack_refuses_a_damaged_pack(damage: Callable[[bytes], bytes]) -> None:
    data, _ = delta_pack()

    with pytest.raises(GitReadError):
        index_pack(damage(data), 50 << 20, 500 << 20)
