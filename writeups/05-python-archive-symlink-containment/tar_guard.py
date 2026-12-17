"""Safe tar extraction guard using realpath, commonpath, link rejection, and O_NOFOLLOW."""

from __future__ import annotations

import os
import posixpath
import shutil
import stat
import tarfile
from pathlib import Path


class TarContainmentError(ValueError):
    """Raised when an archive member attempts path traversal, link escape, or resource abuse."""


def _validate_member_rel_parts(raw_name: str) -> tuple[str, ...]:
    if not raw_name or "\x00" in raw_name or "\\" in raw_name:
        raise TarContainmentError(f"invalid member path: {raw_name!r}")

    if raw_name.startswith("/"):
        raise TarContainmentError(f"absolute member path rejected: {raw_name!r}")

    if len(raw_name) >= 2 and raw_name[1] == ":" and raw_name[0].isalpha():
        raise TarContainmentError(f"drive-prefixed member path rejected: {raw_name!r}")

    # Normalize trailing slash on directory entries while preserving exact segment inspection.
    trimmed = raw_name.rstrip("/")
    if not trimmed:
        return ()

    parts = trimmed.split("/")
    for part in parts:
        if part in {"", ".", ".."}:
            raise TarContainmentError(f"unsafe path segment in member: {raw_name!r}")

    normalized = posixpath.normpath(trimmed)
    if normalized != trimmed or normalized.startswith(".."):
        raise TarContainmentError(f"non-canonical member path rejected: {raw_name!r}")

    return tuple(parts)


def _ensure_safe_dir_chain(dest_root: str, dir_parts: tuple[str, ...]) -> str:
    current = dest_root
    for part in dir_parts:
        current = os.path.join(current, part)
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            os.mkdir(current, 0o755)
            st = os.lstat(current)

        if stat.S_ISLNK(st.st_mode):
            raise TarContainmentError(f"pre-existing symlink in extraction tree: {current}")
        if not stat.S_ISDIR(st.st_mode):
            raise TarContainmentError(f"non-directory collision in extraction path: {current}")

        resolved = os.path.realpath(current)
        if os.path.commonpath([dest_root, resolved]) != dest_root:
            raise TarContainmentError(f"directory escaped root containment: {resolved}")

    return current


def _safe_file_mode(raw_mode: int) -> int:
    # Strip setuid/setgid/sticky and world/group write bits.
    perm = raw_mode & 0o755
    if perm & 0o100:
        return 0o755
    return 0o644


def safe_extract_tar(
    archive_path: Path | str,
    dest_dir: Path | str,
    *,
    max_members: int = 1000,
    max_total_bytes: int = 10 * 1024 * 1024,
) -> list[Path]:
    """Safely extract regular files and directories from a tar archive into dest_dir."""
    dest = Path(dest_dir)
    if dest.exists():
        if dest.is_symlink():
            raise TarContainmentError("destination directory must not be a symlink")
        if not dest.is_dir():
            raise TarContainmentError("destination path is not a directory")
    else:
        dest.mkdir(parents=True, exist_ok=True)

    dest_root = os.path.realpath(dest)
    extracted_paths: list[Path] = []
    member_count = 0
    total_bytes = 0

    with tarfile.open(archive_path, mode="r:*") as tf:
        for member in tf.getmembers():
            member_count += 1
            if member_count > max_members:
                raise TarContainmentError(f"member limit exceeded ({max_members})")

            if member.issym() or member.islnk():
                raise TarContainmentError(f"link member rejected: {member.name!r}")
            if not (member.isreg() or member.isdir()):
                raise TarContainmentError(f"unsupported special file rejected: {member.name!r}")

            parts = _validate_member_rel_parts(member.name)
            if not parts:
                if member.isdir():
                    continue
                raise TarContainmentError("empty file member name")

            if member.isdir():
                _ensure_safe_dir_chain(dest_root, parts)
                continue

            if member.size < 0:
                raise TarContainmentError(f"negative member size: {member.name!r}")
            if total_bytes + member.size > max_total_bytes:
                raise TarContainmentError(
                    f"total extracted byte limit exceeded ({max_total_bytes})"
                )

            parent_dir = _ensure_safe_dir_chain(dest_root, parts[:-1])
            target_path = os.path.join(parent_dir, parts[-1])

            parent_real = os.path.realpath(parent_dir)
            if os.path.commonpath([dest_root, parent_real]) != dest_root:
                raise TarContainmentError(f"parent escaped root containment: {parent_real}")

            try:
                existing = os.lstat(target_path)
            except FileNotFoundError:
                existing = None

            if existing is not None:
                if stat.S_ISLNK(existing.st_mode):
                    raise TarContainmentError(f"target path is a symlink: {target_path}")
                raise TarContainmentError(f"duplicate or colliding target path: {target_path}")

            source = tf.extractfile(member)
            if source is None:
                raise TarContainmentError(f"missing stream for regular file: {member.name!r}")

            open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            fd = os.open(target_path, open_flags, _safe_file_mode(member.mode))
            try:
                fd_stat = os.fstat(fd)
                if not stat.S_ISREG(fd_stat.st_mode):
                    raise TarContainmentError(f"opened target is not a regular file: {target_path}")

                with source, os.fdopen(fd, "wb") as out_file:
                    fd = -1  # Ownership transferred to out_file.
                    shutil.copyfileobj(source, out_file, length=65536)

                written_size = os.lstat(target_path).st_size
                if written_size != member.size:
                    raise TarContainmentError(f"size mismatch extracting {member.name!r}")
                total_bytes += written_size
                if total_bytes > max_total_bytes:
                    raise TarContainmentError("extracted byte limit exceeded")
            except Exception:
                if fd >= 0:
                    os.close(fd)
                raise

            final_real = os.path.realpath(target_path)
            if os.path.commonpath([dest_root, final_real]) != dest_root or final_real == dest_root:
                raise TarContainmentError(f"target escaped root containment: {final_real}")

            extracted_paths.append(Path(final_real))

    return extracted_paths
