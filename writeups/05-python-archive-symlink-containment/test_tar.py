"""Unit tests for archive traversal, symlink/hardlink rejection, and O_NOFOLLOW."""

from __future__ import annotations

import io
import os
import sys
import tarfile
from pathlib import Path

import pytest

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from tar_guard import TarContainmentError, safe_extract_tar  # noqa: E402


def _add_bytes(tf: tarfile.TarFile, name: str, data: bytes, mode: int = 0o644) -> None:
    info = tarfile.TarInfo(name=name)
    info.size = len(data)
    info.mode = mode
    tf.addfile(info, io.BytesIO(data))


def test_clean_archive_extracts_files_and_strips_setuid(tmp_path: Path) -> None:
    archive = tmp_path / "clean.tar"
    dest = tmp_path / "out"

    with tarfile.open(archive, "w") as tf:
        dir_info = tarfile.TarInfo(name="pkg")
        dir_info.type = tarfile.DIRTYPE
        dir_info.mode = 0o755
        tf.addfile(dir_info)
        _add_bytes(tf, "pkg/hello.txt", b"safe content", mode=0o4755)

    extracted = safe_extract_tar(archive, dest)
    assert len(extracted) == 1
    out_file = dest / "pkg" / "hello.txt"
    assert out_file.read_bytes() == b"safe content"
    # Setuid bit must be stripped.
    assert (out_file.stat().st_mode & 0o7000) == 0


@pytest.mark.parametrize(
    "bad_name",
    [
        "../outside.txt",
        "pkg/../../outside.txt",
        "/tmp/absolute.txt",
        "pkg\\..\\escape.txt",
        "C:drive.txt",
        "pkg/./item.txt",
    ],
)
def test_path_traversal_and_non_canonical_names_rejected(tmp_path: Path, bad_name: str) -> None:
    archive = tmp_path / "bad_path.tar"
    dest = tmp_path / "out"

    with tarfile.open(archive, "w") as tf:
        _add_bytes(tf, bad_name, b"nope")

    with pytest.raises(TarContainmentError):
        safe_extract_tar(archive, dest)

    assert not (tmp_path / "outside.txt").exists()


def test_prefix_sibling_directory_collision_blocked(tmp_path: Path) -> None:
    archive = tmp_path / "sibling.tar"
    dest = tmp_path / "extract"
    sibling = tmp_path / "extract_sibling"
    sibling.mkdir()

    with tarfile.open(archive, "w") as tf:
        _add_bytes(tf, "../extract_sibling/pwn.txt", b"bad")

    with pytest.raises(TarContainmentError):
        safe_extract_tar(archive, dest)

    assert not (sibling / "pwn.txt").exists()


def test_symlink_and_hardlink_members_rejected(tmp_path: Path) -> None:
    outside = tmp_path / "outside_dir"
    outside.mkdir()
    dest = tmp_path / "out"

    sym_archive = tmp_path / "sym.tar"
    with tarfile.open(sym_archive, "w") as tf:
        sym = tarfile.TarInfo(name="sub")
        sym.type = tarfile.SYMTYPE
        sym.linkname = str(outside)
        tf.addfile(sym)
        _add_bytes(tf, "sub/drop.txt", b"escaped")

    with pytest.raises(TarContainmentError):
        safe_extract_tar(sym_archive, dest)
    assert not (outside / "drop.txt").exists()

    hard_archive = tmp_path / "hard.tar"
    outside_file = outside / "secret.txt"
    outside_file.write_text("do-not-link", encoding="utf-8")
    with tarfile.open(hard_archive, "w") as tf:
        lnk = tarfile.TarInfo(name="alias.txt")
        lnk.type = tarfile.LNKTYPE
        lnk.linkname = str(outside_file)
        tf.addfile(lnk)

    with pytest.raises(TarContainmentError):
        safe_extract_tar(hard_archive, dest)


def test_preexisting_symlink_directory_in_dest_rejected(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    dest = tmp_path / "out"
    dest.mkdir()
    os.symlink(outside, dest / "sub")

    archive = tmp_path / "into_symlink_dir.tar"
    with tarfile.open(archive, "w") as tf:
        _add_bytes(tf, "sub/payload.txt", b"blocked")

    with pytest.raises(TarContainmentError):
        safe_extract_tar(archive, dest)
    assert not (outside / "payload.txt").exists()


def test_preexisting_target_symlink_blocked_by_o_nofollow(tmp_path: Path) -> None:
    outside_target = tmp_path / "outside_target.txt"
    outside_target.write_text("original", encoding="utf-8")

    dest = tmp_path / "out"
    dest.mkdir()
    os.symlink(outside_target, dest / "item.txt")

    archive = tmp_path / "overwrite_symlink.tar"
    with tarfile.open(archive, "w") as tf:
        _add_bytes(tf, "item.txt", b"overwritten")

    with pytest.raises(TarContainmentError):
        safe_extract_tar(archive, dest)
    assert outside_target.read_text(encoding="utf-8") == "original"


def test_special_files_and_size_limits_rejected(tmp_path: Path) -> None:
    dest = tmp_path / "out"

    fifo_archive = tmp_path / "fifo.tar"
    with tarfile.open(fifo_archive, "w") as tf:
        fifo = tarfile.TarInfo(name="pipe")
        fifo.type = tarfile.FIFOTYPE
        tf.addfile(fifo)

    with pytest.raises(TarContainmentError):
        safe_extract_tar(fifo_archive, dest)

    big_archive = tmp_path / "big.tar"
    with tarfile.open(big_archive, "w") as tf:
        _add_bytes(tf, "big.bin", b"A" * 256)

    with pytest.raises(TarContainmentError):
        safe_extract_tar(big_archive, dest, max_total_bytes=128)
